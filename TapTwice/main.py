import hashlib
import io
import re
import secrets
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pyaxmlparser import APK

app = FastAPI(
    title="TapTwice",
    description="Zero-execution, 100% in-memory static triage engine for suspicious files, APKs, and shortened links.",
    version="1.1.0",
)

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB guardrail for non-APK files
DANGEROUS_EXTS = (".exe", ".bat", ".cmd", ".scr", ".vbs", ".ps1", ".js", ".msi", ".apk")
DOUBLE_EXT_PATTERNS = (
    ".pdf.exe", ".docx.exe", ".xlsx.exe", ".jpg.exe", ".png.exe",
    ".txt.bat", ".pdf.scr", ".zip.exe", ".doc.js", ".pdf.vbs",
)

# High-risk Android permissions mapped to plain-English explanations & severity weights
DANGEROUS_PERMISSIONS = {
    "BIND_ACCESSIBILITY_SERVICE": {
        "severity": "HIGH",
        "weight": 40,
        "category": "Permissions",
        "title": "Full Screen & Tap Control",
        "reason": "Can read everything on your screen and tap buttons for you (primary spyware/banking trojan vector).",
    },
    "READ_SMS": {
        "severity": "HIGH",
        "weight": 35,
        "category": "Permissions",
        "title": "SMS Message Access (OTP Theft)",
        "reason": "Can read incoming SMS messages including one-time banking and wallet verification codes.",
    },
    "RECEIVE_SMS": {
        "severity": "HIGH",
        "weight": 30,
        "category": "Permissions",
        "title": "Live SMS Interception",
        "reason": "Can intercept SMS messages as they arrive before you see them.",
    },
    "SEND_SMS": {
        "severity": "HIGH",
        "weight": 25,
        "category": "Permissions",
        "title": "Silent SMS Sending",
        "reason": "Can send SMS messages in the background without your approval (premium fraud or worm propagation).",
    },
    "SYSTEM_ALERT_WINDOW": {
        "severity": "MEDIUM",
        "weight": 20,
        "category": "Permissions",
        "title": "Draw Over Other Apps",
        "reason": "Can render fake login screens on top of banking or wallet apps to steal PINs.",
    },
    "READ_CONTACTS": {
        "severity": "MEDIUM",
        "weight": 15,
        "category": "Permissions",
        "title": "Contact List Access",
        "reason": "Can harvest your entire address book for phishing or extortion campaigns.",
    },
    "RECORD_AUDIO": {
        "severity": "MEDIUM",
        "weight": 18,
        "category": "Permissions",
        "title": "Microphone Recording",
        "reason": "Can record audio through your device microphone.",
    },
    "ACCESS_FINE_LOCATION": {
        "severity": "MEDIUM",
        "weight": 12,
        "category": "Permissions",
        "title": "Precise GPS Location",
        "reason": "Can track your exact real-world coordinates.",
    },
}

KNOWN_APPS = {
    "esewa": "com.f1soft.esewa",
    "khalti": "com.khalti",
    "imepay": "com.swifttechnology.imepay",
    "whatsapp": "com.whatsapp",
    "telegram": "org.telegram.messenger",
}

SUSPICIOUS_URL_KEYWORDS = (
    "login", "verify", "update", "secure", "account", "wallet", "esewa",
    "khalti", "imepay", "claim", "reward", "gift", "bonus", "kyc", "otp",
)

SUSPICIOUS_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf", ".ru", ".buzz")

HIGH_TRIGGERS = {
    "MAGIC_BYTE_SPOOFING",
    "DOUBLE_EXTENSION_SPOOF",
    "FAKE_APP_IMPERSONATION",
    "HIDDEN_EXECUTABLE_IN_ZIP",
    "OFFICE_MACRO_DETECTED",
    "PDF_LAUNCH_COMMAND",
    "BIND_ACCESSIBILITY_SERVICE",
    "READ_SMS",
    "DYNAMIC_CODE_LOADING",
    "SHELL_OR_ROOT_EXECUTION",
}

FRONTEND_HTML = Path(__file__).resolve().parent / "norm.html"


@app.get("/")
async def serve_frontend():
    if FRONTEND_HTML.exists():
        return FileResponse(FRONTEND_HTML)
    return {"status": f"Could not find {FRONTEND_HTML}"}


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "engine": "TapTwice Static Triage Engine",
        "version": app.version,
        "mode": "100% in-memory, zero-execution",
    }


PLANS = {
    "free": {
        "id": "free",
        "name": "Free",
        "tagline": "Everyday safety for students & individuals.",
        "price_npr_monthly": 0,
        "price_npr_annual": 0,
        "price_usd_monthly": 0,
        "price_usd_annual": 0,
        "daily_scan_limit": 5,
        "export_enabled": False,
        "features": [
            "5 custom file / link scans per day",
            "APK X-Ray, PDF, ZIP & Office triage",
            "Magic-byte & brand impersonation checks",
            "Emergency recovery checklist",
        ],
    },
    "pro": {
        "id": "pro",
        "name": "Pro",
        "tagline": "Unlimited triage & exportable forensic reports.",
        "price_npr_monthly": 199,
        "price_npr_annual": 159,
        "price_usd_monthly": 1.99,
        "price_usd_annual": 1.50,
        "daily_scan_limit": None,
        "export_enabled": True,
        "recommended": True,
        "features": [
            "Unlimited daily file & link scans",
            "Export reports (.txt & .json)",
            "Priority deep DEX bytecode scanning",
            "Telegram / WhatsApp bot alerts (roadmap)",
        ],
    },
    "shield": {
        "id": "shield",
        "name": "API Shield",
        "tagline": "For teams, SMEs, wallets & HR portals.",
        "price_npr_monthly": 1499,
        "price_npr_annual": 1199,
        "price_usd_monthly": 12.0,
        "price_usd_annual": 9.5,
        "daily_scan_limit": None,
        "export_enabled": True,
        "features": [
            "REST API access (10,000 scans / mo)",
            "Fake-app alerts (eSewa, Khalti, banks)",
            "Custom official package allowlist",
            "Priority incident response playbook",
        ],
    },
}

VALID_PAYMENT_METHODS = {"esewa", "khalti", "card"}


@app.get("/plans")
async def get_plans():
    return {
        "currency_default": "NPR",
        "annual_discount_pct": 20,
        "demo_mode": True,
        "plans": list(PLANS.values()),
    }


@app.post("/billing/checkout-demo")
async def checkout_demo(
    plan_id: str = Form(...),
    billing_cycle: str = Form("monthly"),
    payment_method: str = Form("esewa"),
    email: str = Form(""),
):
    plan_key = plan_id.strip().lower()
    cycle = billing_cycle.strip().lower()
    method = payment_method.strip().lower()

    if plan_key not in PLANS:
        raise HTTPException(status_code=400, detail="Unknown plan selected.")
    if cycle not in ("monthly", "annual"):
        raise HTTPException(status_code=400, detail="Billing cycle must be 'monthly' or 'annual'.")
    if plan_key != "free" and method not in VALID_PAYMENT_METHODS:
        raise HTTPException(status_code=400, detail="Supported payment methods: esewa, khalti, card.")

    plan = PLANS[plan_key]
    amount_npr = plan["price_npr_annual"] if cycle == "annual" else plan["price_npr_monthly"]
    amount_usd = plan["price_usd_annual"] if cycle == "annual" else plan["price_usd_monthly"]
    token = f"TT-{plan_key.upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"

    return {
        "status": "activated",
        "demo_mode": True,
        "notice": "Prototype checkout only — no real payment was charged.",
        "plan": plan,
        "billing_cycle": cycle,
        "payment_method": method if plan_key != "free" else "none",
        "amount_npr": amount_npr,
        "amount_usd": amount_usd,
        "license_key": token if plan_key != "free" else None,
        "email": email.strip() or None,
        "activated_at": datetime.now(timezone.utc).isoformat(),
    }


def detect_magic_signature(content: bytes) -> dict:
    header_hex = " ".join(f"{b:02X}" for b in content[:8]) if content else "EMPTY"
    if content.startswith(b"MZ"):
        label = "Windows Executable (PE / MZ)"
    elif content.startswith(b"%PDF"):
        label = "PDF Document (%PDF)"
    elif content.startswith(b"PK\x03\x04"):
        label = "ZIP / APK / Office Container (PK)"
    elif content.startswith(b"\x7fELF"):
        label = "Linux Executable (ELF)"
    elif content.startswith(b"\x89PNG\r\n\x1a\n"):
        label = "PNG Image"
    elif content.startswith(b"\xff\xd8\xff"):
        label = "JPEG Image"
    elif content.startswith(b"\xd0\xcf\x11\xe0"):
        label = "Legacy Office Compound File (OLE)"
    else:
        label = "Generic / Unrecognized Binary"
    return {"hex": header_hex, "signature": label}


def calculate_risk_score(flags: list) -> int:
    if not flags:
        return 0
    total = sum(f.get("weight", 15) for f in flags)
    return min(100, total)


def build_pipeline_status(flags: list, ext: str, is_apk: bool) -> list:
    codes = {f["permission"] for f in flags}

    magic_fail = bool(codes & {"MAGIC_BYTE_SPOOFING", "DOUBLE_EXTENSION_SPOOF", "INVALID_PDF_HEADER"})
    identity_fail = bool(codes & {"FAKE_APP_IMPERSONATION"})
    structure_warn = bool(codes & {
        "ENCRYPTED_ARCHIVE", "HIDDEN_EXECUTABLE_IN_ZIP", "CORRUPT_ARCHIVE",
        "OFFICE_MACRO_DETECTED", "INVALID_OFFICE_FILE", "PDF_EMBEDDED_JAVASCRIPT",
        "PDF_AUTO_ACTION", "PDF_LAUNCH_COMMAND",
    })
    perms_warn = bool(codes & set(DANGEROUS_PERMISSIONS.keys()))
    bytecode_fail = bool(codes & {"DYNAMIC_CODE_LOADING", "SHELL_OR_ROOT_EXECUTION"})

    return [
        {"stage": "Magic Bytes", "status": "fail" if magic_fail else "pass"},
        {
            "stage": "Identity" if is_apk else "File Name",
            "status": "fail" if identity_fail else ("warn" if "DOUBLE_EXTENSION_SPOOF" in codes else "pass"),
        },
        {
            "stage": "Permissions" if is_apk else "Structure",
            "status": "fail" if (perms_warn and any(f["severity"] == "HIGH" for f in flags if f["category"] == "Permissions")) or (
                codes & {"HIDDEN_EXECUTABLE_IN_ZIP", "OFFICE_MACRO_DETECTED", "PDF_LAUNCH_COMMAND"}
            ) else ("warn" if (perms_warn or structure_warn) else "pass"),
        },
        {
            "stage": "Bytecode" if is_apk else "Macros / JS",
            "status": "fail" if bytecode_fail or (codes & {"OFFICE_MACRO_DETECTED", "PDF_LAUNCH_COMMAND"}) else (
                "warn" if (codes & {"PDF_EMBEDDED_JAVASCRIPT", "PDF_AUTO_ACTION"}) else "pass"
            ),
        },
    ]


def build_recovery_steps(flags: list, ext: str, risk_level: str) -> list:
    if risk_level == "LOW":
        return []

    flag_codes = {f["permission"] for f in flags}
    steps = [
        {
            "title": "Disconnect Immediately",
            "detail": "Turn on Airplane Mode (or unplug Wi-Fi/Ethernet) to stop the file from sending stolen data or downloading additional payloads.",
            "priority": "critical",
        }
    ]

    if ext == ".apk":
        if "BIND_ACCESSIBILITY_SERVICE" in flag_codes or "SYSTEM_ALERT_WINDOW" in flag_codes:
            steps.append({
                "title": "Revoke Screen Control First",
                "detail": "Go to Settings → Accessibility & Special App Access and disable this app before uninstalling (malware often blocks the uninstall button otherwise).",
                "priority": "critical",
            })
        steps.append({
            "title": "Uninstall in Safe Mode",
            "detail": "Hold Power → long-press 'Power Off' to reboot into Android Safe Mode, then uninstall the app via Settings → Apps.",
            "priority": "high",
        })
        if flag_codes & {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "FAKE_APP_IMPERSONATION"}:
            steps.append({
                "title": "Lock Down Wallets & Banking",
                "detail": "From a different clean device, change your eSewa, Khalti, bank PINs, and email passwords immediately—your OTPs may have been intercepted.",
                "priority": "critical",
            })
        if "SHELL_OR_ROOT_EXECUTION" in flag_codes or "DYNAMIC_CODE_LOADING" in flag_codes:
            steps.append({
                "title": "Back Up Data & Factory Reset",
                "detail": "Because this APK can execute hidden payloads or shell commands, back up only photos and contacts and perform a full Factory Reset.",
                "priority": "high",
            })
    else:
        steps.append({
            "title": "Close & Permanently Delete",
            "detail": "Close the file or program immediately, delete it from Downloads, and empty the Recycle Bin / Trash.",
            "priority": "high",
        })
        steps.append({
            "title": "Run an Offline Security Scan",
            "detail": "Open Windows Security → Virus & Threat Protection → Scan Options → run 'Microsoft Defender Offline Scan' (or equivalent macOS/Linux scan).",
            "priority": "high",
        })
        if flag_codes & {"MAGIC_BYTE_SPOOFING", "DOUBLE_EXTENSION_SPOOF", "HIDDEN_EXECUTABLE_IN_ZIP", "OFFICE_MACRO_DETECTED", "PDF_LAUNCH_COMMAND"}:
            steps.append({
                "title": "Rotate Saved Passwords",
                "detail": "From a different clean device, change passwords for your email, banking, and any accounts stored in your browser.",
                "priority": "critical",
            })

    steps.append({
        "title": "Preserve the SHA-256 Evidence",
        "detail": "Copy the SHA-256 fingerprint from the report above if you need to report this file to your bank, IT team, or Cyber Bureau.",
        "priority": "normal",
    })
    return steps


def add_flag(flags: list, code: str, severity: str, category: str, title: str, reason: str, weight: int):
    if any(f["permission"] == code and f["reason"] == reason for f in flags):
        return
    flags.append({
        "permission": code,
        "severity": severity,
        "category": category,
        "title": title,
        "reason": reason,
        "weight": weight,
    })


@app.post("/scan-file")
async def scan_file(file: UploadFile = File(...)):
    content = await file.read()
    filename = file.filename or "unknown"
    lower_name = filename.lower()
    ext = Path(lower_name).suffix

    # Apply 50 MB guardrail only to non-APK files
    if ext != ".apk" and len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Non-APK files are limited to 50 MB.")

    sha256_hash = hashlib.sha256(content).hexdigest()
    magic = detect_magic_signature(content)
    flags = []
    meta = {
        "file_type": ext.lstrip(".").upper() or "UNKNOWN",
        "size_kb": round(len(content) / 1024, 1),
        "magic_hex": magic["hex"],
        "magic_signature": magic["signature"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }

    # 1. Double-Extension & Magic-Byte Spoofing Checks
    if any(lower_name.endswith(bad) for bad in DOUBLE_EXT_PATTERNS):
        add_flag(
            flags,
            "DOUBLE_EXTENSION_SPOOF",
            "HIGH",
            "Evasion",
            "Disguised Double Extension",
            "Filename ends with a fake double extension to masquerade an executable as a harmless document or image.",
            45,
        )

    if content.startswith(b"MZ") and ext not in (".exe", ".dll", ".msi"):
        add_flag(
            flags,
            "MAGIC_BYTE_SPOOFING",
            "HIGH",
            "Evasion",
            "Windows Executable Header Mismatch",
            f"File claims to be '{ext or 'no extension'}', but its raw magic header (4D 5A / MZ) is a Windows executable.",
            50,
        )

    # 2. APK Static Analysis (100% in-memory)
    if ext == ".apk":
        try:
            apk = APK(content, raw=True)
            app_name = apk.application or filename
            pkg = apk.package or "unknown"
            perms = apk.get_permissions() or []
            meta["app_name"] = app_name
            meta["package_name"] = pkg
            meta["total_permissions"] = len(perms)

            for brand, real_pkg in KNOWN_APPS.items():
                if brand in lower_name and pkg != real_pkg:
                    add_flag(
                        flags,
                        "FAKE_APP_IMPERSONATION",
                        "HIGH",
                        "Identity",
                        f"Brand Impersonation ({brand.title()})",
                        f"Filename claims to be '{brand}', but Android package ID is '{pkg}' instead of official '{real_pkg}'.",
                        50,
                    )

            for p in perms:
                short_p = p.split(".")[-1]
                if short_p in DANGEROUS_PERMISSIONS:
                    spec = DANGEROUS_PERMISSIONS[short_p]
                    add_flag(
                        flags,
                        short_p,
                        spec["severity"],
                        spec["category"],
                        spec["title"],
                        spec["reason"],
                        spec["weight"],
                    )

            # Deep Bytecode Red-Flag Scan (classes.dex)
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                dex_files = [n for n in zf.namelist() if n.endswith(".dex")]
                meta["dex_count"] = len(dex_files)
                for dex_name in dex_files[:2]:
                    dex_bytes = zf.read(dex_name)
                    if b"DexClassLoader" in dex_bytes:
                        add_flag(
                            flags,
                            "DYNAMIC_CODE_LOADING",
                            "HIGH",
                            "Bytecode",
                            "Hidden Dynamic Code Loading",
                            "Contains DexClassLoader — can download and execute hidden payloads after installation.",
                            35,
                        )
                    if b"Runtime;->exec" in dex_bytes or b"/system/bin/su" in dex_bytes:
                        add_flag(
                            flags,
                            "SHELL_OR_ROOT_EXECUTION",
                            "HIGH",
                            "Bytecode",
                            "Shell / Root Command Execution",
                            "Contains bytecode references to Runtime;->exec or /system/bin/su to run system commands.",
                            40,
                        )
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid APK file: {str(e)}")

    # 3. ZIP Archive Inspection (No Extraction)
    elif ext == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = zf.namelist()
                meta["contained_files"] = len(names)
                if any(info.flag_bits & 0x1 for info in zf.infolist()):
                    add_flag(
                        flags,
                        "ENCRYPTED_ARCHIVE",
                        "MEDIUM",
                        "Evasion",
                        "Password-Protected Archive",
                        "Encrypted ZIP hides file contents from automated email and antivirus scanners.",
                        25,
                    )
                for name in names:
                    if name.lower().endswith(DANGEROUS_EXTS):
                        add_flag(
                            flags,
                            "HIDDEN_EXECUTABLE_IN_ZIP",
                            "HIGH",
                            "Structure",
                            "Hidden Executable Inside ZIP",
                            f"Archive contains executable or script file: '{name}'.",
                            45,
                        )
        except zipfile.BadZipFile:
            add_flag(
                flags,
                "CORRUPT_ARCHIVE",
                "MEDIUM",
                "Structure",
                "Corrupt or Disguised ZIP",
                "File uses a .zip extension but does not match valid ZIP archive structure.",
                25,
            )

    # 4. PDF Static Inspection
    elif ext == ".pdf":
        if not content.startswith(b"%PDF"):
            add_flag(
                flags,
                "INVALID_PDF_HEADER",
                "HIGH",
                "Evasion",
                "Invalid PDF File Header",
                "File is named .pdf but does not begin with a valid %PDF signature.",
                35,
            )
        if b"/JavaScript" in content or b"/JS" in content:
            add_flag(
                flags,
                "PDF_EMBEDDED_JAVASCRIPT",
                "MEDIUM",
                "Structure",
                "Embedded JavaScript",
                "PDF contains embedded JavaScript tags that can trigger exploits or unwanted prompts.",
                25,
            )
        if b"/OpenAction" in content or b"/AA" in content:
            add_flag(
                flags,
                "PDF_AUTO_ACTION",
                "MEDIUM",
                "Structure",
                "Automatic Open Action",
                "PDF triggers an automatic action immediately upon opening the document.",
                20,
            )
        if b"/Launch" in content:
            add_flag(
                flags,
                "PDF_LAUNCH_COMMAND",
                "HIGH",
                "Structure",
                "External Launch Command",
                "PDF attempts to launch an external program or OS command.",
                45,
            )

    # 5. Office Document Macro Check
    elif ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm"):
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                if any("vbaproject.bin" in n.lower() for n in zf.namelist()):
                    add_flag(
                        flags,
                        "OFFICE_MACRO_DETECTED",
                        "HIGH",
                        "Structure",
                        "Embedded VBA Macro Detected",
                        "Document contains vbaProject.bin macros capable of executing arbitrary code when enabled.",
                        45,
                    )
        except zipfile.BadZipFile:
            add_flag(
                flags,
                "INVALID_OFFICE_FILE",
                "MEDIUM",
                "Structure",
                "Invalid Office Structure",
                "File structure does not match a standard OpenXML Office document.",
                20,
            )

    # Verdict & Score
    if any(f["permission"] in HIGH_TRIGGERS for f in flags) or len(flags) >= 3:
        risk_level = "HIGH"
    elif len(flags) > 0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    risk_score = calculate_risk_score(flags)
    if risk_level == "HIGH" and risk_score < 65:
        risk_score = 65

    pipeline = build_pipeline_status(flags, ext, ext == ".apk")

    return {
        "filename": filename,
        "app_name": meta.get("app_name", filename),
        "package_name": meta.get("package_name", f"{meta['file_type']} • {meta['size_kb']} KB"),
        "total_permissions": meta.get("total_permissions", 0),
        "sha256": sha256_hash,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "flags": flags,
        "pipeline": pipeline,
        "recovery_steps": build_recovery_steps(flags, ext, risk_level),
        "meta": meta,
    }


@app.post("/scan-apk")
async def scan_apk(file: UploadFile = File(...)):
    return await scan_file(file)


def analyze_url_signals(original_url: str, final_url: str, redirect_count: int) -> tuple[list, str, int]:
    signals = []
    parsed_final = urlparse(final_url)
    host = (parsed_final.hostname or "").lower()
    path = (parsed_final.path or "").lower()

    if parsed_final.scheme == "http":
        signals.append({"severity": "MEDIUM", "title": "Unencrypted HTTP Connection", "reason": "Final destination does not use HTTPS encryption."})
    if redirect_count >= 3:
        signals.append({"severity": "MEDIUM", "title": f"Multiple Redirect Hops ({redirect_count})", "reason": "Chained redirects are often used to obscure phishing destinations from link scanners."})
    if "@" in final_url:
        signals.append({"severity": "HIGH", "title": "Deceptive '@' Symbol in URL", "reason": "Browsers ignore text before '@', allowing attackers to spoof trusted domains."})
    if host.startswith("xn--") or ".xn--" in host:
        signals.append({"severity": "HIGH", "title": "Punycode / Lookalike Characters", "reason": "Domain uses internationalized encoding that can visually mimic legitimate brand names."})
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        signals.append({"severity": "HIGH", "title": "Raw IP Address Host", "reason": "Legitimate apps and banks rarely direct users to bare IP addresses."})
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        signals.append({"severity": "MEDIUM", "title": "High-Abuse Top-Level Domain", "reason": f"Domain '{host}' uses a TLD frequently abused in phishing campaigns."})
    if any(path.endswith(ext) for ext in (".apk", ".exe", ".zip", ".scr", ".bat", ".msi")):
        signals.append({"severity": "HIGH", "title": "Direct Executable / Archive Download", "reason": f"Link points straight to a downloadable file ('{Path(path).suffix}'). Download only after verifying the source."})
    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in host or kw in path]
    if matched_kw and redirect_count > 0:
        signals.append({"severity": "MEDIUM", "title": "Sensitive Keyword After Redirect", "reason": f"Destination contains lure terms ({', '.join(matched_kw[:3])}) reached through a redirect."})

    if any(s["severity"] == "HIGH" for s in signals):
        level = "HIGH"
        score = min(100, 65 + len(signals) * 10)
    elif signals:
        level = "MEDIUM"
        score = min(64, 25 + len(signals) * 12)
    else:
        level = "LOW"
        score = 0

    return signals, level, score


@app.post("/unwrap-url")
async def unwrap_url(url: str = Form(...)):
    target = url.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Please provide a URL to inspect.")
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            resp = await client.get(target, headers={"User-Agent": "TapTwice-LinkInspector/1.0"})

        hops = []
        for r in resp.history:
            hops.append({
                "url": str(r.url),
                "status_code": r.status_code,
                "domain": urlparse(str(r.url)).hostname or str(r.url),
            })
        hops.append({
            "url": str(resp.url),
            "status_code": resp.status_code,
            "domain": urlparse(str(resp.url)).hostname or str(resp.url),
        })

        final_url = str(resp.url)
        signals, risk_level, risk_score = analyze_url_signals(target, final_url, len(resp.history))

        return {
            "original_url": target,
            "final_url": final_url,
            "final_domain": urlparse(final_url).hostname or final_url,
            "redirect_count": len(resp.history),
            "status_code": resp.status_code,
            "hops": [h["url"] for h in hops],
            "hop_details": hops,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "signals": signals,
        }
    except httpx.RequestError as e:
        raise HTTPException(status_code=400, detail=f"Could not reach URL: {str(e)}")

import hashlib
import io
import zipfile
from pathlib import Path

import httpx
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pyaxmlparser import APK

app = FastAPI(title="TapTwice")

MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB guardrail for non-APK files
DANGEROUS_EXTS = (".exe", ".bat", ".cmd", ".scr", ".vbs", ".ps1", ".js", ".msi", ".apk")

# Keys match short_p (without "android.permission." prefix)
DANGEROUS_PERMISSIONS = {
    "READ_SMS": "Can read your incoming SMS messages (OTP theft risk).",
    "RECEIVE_SMS": "Can intercept SMS messages as they arrive.",
    "SEND_SMS": "Can send SMS messages without your approval.",
    "READ_CONTACTS": "Can harvest your entire contact list.",
    "BIND_ACCESSIBILITY_SERVICE": "Can read your screen and tap buttons for you (high-risk spyware vector).",
    "SYSTEM_ALERT_WINDOW": "Can draw fake login overlays on top of other apps.",
    "RECORD_AUDIO": "Can record audio through your microphone.",
    "ACCESS_FINE_LOCATION": "Can track your exact GPS location.",
}

KNOWN_APPS = {
    "esewa": "com.f1soft.esewa",
    "khalti": "com.khalti",
    "imepay": "com.swifttechnology.imepay",
    "whatsapp": "com.whatsapp",
    "telegram": "org.telegram.messenger",
}

FRONTEND_HTML = Path(__file__).resolve().parent / "norm.html"


@app.get("/")
async def serve_frontend():
    if FRONTEND_HTML.exists():
        return FileResponse(FRONTEND_HTML)
    return {"status": f"Could not find {FRONTEND_HTML}"}
def build_recovery_steps(flags: list, ext: str, risk_level: str) -> list:
    if risk_level == "LOW":
        return []

    flag_codes = {f["permission"] for f in flags}
    steps = [
        "1. Disconnect Immediately: Turn on Airplane Mode (or unplug Wi-Fi/Ethernet) to stop the file from sending stolen data or downloading more malware."
    ]

    if ext == ".apk":
        if "BIND_ACCESSIBILITY_SERVICE" in flag_codes or "SYSTEM_ALERT_WINDOW" in flag_codes:
            steps.append("2. Revoke Control First: Go to Settings → Accessibility & Special App Access → disable this app before uninstalling (malware often blocks the uninstall button otherwise).")
        steps.append("3. Uninstall in Safe Mode: Hold Power → long-press 'Power Off' to reboot into Android Safe Mode, then uninstall the app from Settings → Apps.")
        if flag_codes & {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "FAKE_APP_IMPERSONATION"}:
            steps.append("4. Lock Down Wallets & Banking: From a DIFFERENT clean device, change your eSewa/Khalti/bank PINs and passwords immediately—your OTPs may have been intercepted.")
        if "SHELL_OR_ROOT_EXECUTION" in flag_codes or "DYNAMIC_CODE_LOADING" in flag_codes:
            steps.append("5. Backup & Factory Reset: Because this APK can run hidden payloads or shell commands, back up only photos/contacts and perform a Factory Reset for full safety.")
    else:
        steps.append("2. Close & Delete: Close the file/program immediately, delete it from Downloads, and empty the Recycle Bin.")
        steps.append("3. Run Offline Scan: Open Windows Security → Virus & Threat Protection → Scan Options → run 'Microsoft Defender Offline Scan'.")
        if flag_codes & {"MAGIC_BYTE_SPOOFING", "DOUBLE_EXTENSION_SPOOF", "HIDDEN_EXECUTABLE_IN_ZIP", "OFFICE_MACRO_DETECTED", "PDF_LAUNCH_COMMAND"}:
            steps.append("4. Rotate Passwords: From a DIFFERENT clean device, change passwords for your email, banking, and any accounts saved in your browser.")

    steps.append("Final Step — Save Evidence: Copy the SHA-256 fingerprint above if you need to report the scam to your bank, IT team, or Cyber Bureau.")
    return steps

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
    flags = []
    meta = {
        "file_type": ext.lstrip(".").upper() or "UNKNOWN",
        "size_kb": round(len(content) / 1024, 1),
    }

    # 1. Double-Extension & Magic-Byte Spoofing Check
    if any(lower_name.endswith(bad) for bad in (".pdf.exe", ".docx.exe", ".jpg.exe", ".txt.bat", ".pdf.scr")):
        flags.append({
            "permission": "DOUBLE_EXTENSION_SPOOF",
            "reason": "Filename uses a fake double extension to disguise an executable.",
        })

    if content.startswith(b"MZ") and ext not in (".exe", ".dll", ".msi"):
        flags.append({
            "permission": "MAGIC_BYTE_SPOOFING",
            "reason": f"File claims to be '{ext}', but its raw header (MZ) is a Windows executable.",
        })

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
                    flags.append({
                        "permission": "FAKE_APP_IMPERSONATION",
                        "reason": f"Filename claims to be '{brand}', but package ID is '{pkg}' instead of '{real_pkg}'.",
                    })

            for p in perms:
                short_p = p.split(".")[-1]
                if short_p in DANGEROUS_PERMISSIONS:
                    flags.append({"permission": short_p, "reason": DANGEROUS_PERMISSIONS[short_p]})

            # Deep Bytecode Red-Flag Scan (classes.dex)
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                dex_files = [n for n in zf.namelist() if n.endswith(".dex")]
                for dex_name in dex_files[:2]:
                    dex_bytes = zf.read(dex_name)
                    if b"DexClassLoader" in dex_bytes and not any(f["permission"] == "DYNAMIC_CODE_LOADING" for f in flags):
                        flags.append({
                            "permission": "DYNAMIC_CODE_LOADING",
                            "reason": "App can download and execute hidden code after installation (common malware evasion technique).",
                        })
                    if (b"Runtime;->exec" in dex_bytes or b"/system/bin/su" in dex_bytes) and not any(f["permission"] == "SHELL_OR_ROOT_EXECUTION" for f in flags):
                        flags.append({
                            "permission": "SHELL_OR_ROOT_EXECUTION",
                            "reason": "App contains code to execute system shell commands or check for root access.",
                        })
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid APK file: {str(e)}")

    # 3. ZIP Archive Inspection (No Extraction)
    elif ext == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = zf.namelist()
                meta["contained_files"] = len(names)
                if any(info.flag_bits & 0x1 for info in zf.infolist()):
                    flags.append({
                        "permission": "ENCRYPTED_ARCHIVE",
                        "reason": "Password-protected ZIP—commonly used to hide malware from antivirus scanners.",
                    })
                for name in names:
                    if name.lower().endswith(DANGEROUS_EXTS):
                        flags.append({
                            "permission": "HIDDEN_EXECUTABLE_IN_ZIP",
                            "reason": f"Archive contains executable/script file: '{name}'.",
                        })
        except zipfile.BadZipFile:
            flags.append({
                "permission": "CORRUPT_ARCHIVE",
                "reason": "File has a .zip extension but is not a valid ZIP archive.",
            })

    # 4. PDF Static Inspection
    elif ext == ".pdf":
        if not content.startswith(b"%PDF"):
            flags.append({
                "permission": "INVALID_PDF_HEADER",
                "reason": "File is named .pdf but does not start with a valid %PDF header.",
            })
        if b"/JavaScript" in content or b"/JS" in content:
            flags.append({
                "permission": "PDF_EMBEDDED_JAVASCRIPT",
                "reason": "PDF contains embedded JavaScript—can be abused to run exploits on open.",
            })
        if b"/OpenAction" in content or b"/AA" in content:
            flags.append({
                "permission": "PDF_AUTO_ACTION",
                "reason": "PDF triggers an automatic action as soon as the document is opened.",
            })
        if b"/Launch" in content:
            flags.append({
                "permission": "PDF_LAUNCH_COMMAND",
                "reason": "PDF attempts to launch an external program or command.",
            })

    # 5. Office Document Macro Check (.docx, .xlsx, .pptx, .docm, .xlsm)
    elif ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm"):
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                if any("vbaproject.bin" in n.lower() for n in zf.namelist()):
                    flags.append({
                        "permission": "OFFICE_MACRO_DETECTED",
                        "reason": "Document contains VBA macros (vbaProject.bin) that can execute hidden code.",
                    })
        except zipfile.BadZipFile:
            flags.append({
                "permission": "INVALID_OFFICE_FILE",
                "reason": "File structure does not match a valid Office document.",
            })

    # Verdict
    high_triggers = {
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
    if any(f["permission"] in high_triggers for f in flags) or len(flags) >= 3:
        risk_level = "HIGH"
    elif len(flags) > 0:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "filename": filename,
        "app_name": meta.get("app_name", filename),
        "package_name": meta.get("package_name", f"{meta['file_type']} • {meta['size_kb']} KB"),
        "total_permissions": meta.get("total_permissions", 0),
        "sha256": sha256_hash,
        "risk_level": risk_level,
        "flags": flags,
        "recovery_steps": build_recovery_steps(flags, ext, risk_level),
        "meta": meta,
    }


@app.post("/scan-apk")
async def scan_apk(file: UploadFile = File(...)):
    return await scan_file(file)


@app.post("/unwrap-url")
async def unwrap_url(url: str = Form(...)):
    target = url.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            resp = await client.get(target, headers={"User-Agent": "TapTwice-LinkInspector/1.0"})

        hops = [str(r.url) for r in resp.history] + [str(resp.url)]

        return {
            "original_url": target,
            "final_url": str(resp.url),
            "redirect_count": len(resp.history),
            "status_code": resp.status_code,
            "hops": hops,
        }
    except httpx.RequestError as e:
        raise HTTPException(status_code=400, detail=f"Could not reach URL: {str(e)}")
    
import hashlib
import os
import tempfile
from fastapi import FastAPI, File, Form, UploadFile, HTTPException
from fastapi.responses import FileResponse
from pyaxmlparser import APK
import httpx
from pathlib import Path

app = FastAPI(title="Gutcheck")

# Permissions that are red flags for simple/offline apps
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "Can read your incoming SMS messages (OTP theft risk).",
    "android.permission.RECEIVE_SMS": "Can intercept SMS messages as they arrive.",
    "android.permission.SEND_SMS": "Can send SMS messages without your approval.",
    "android.permission.READ_CONTACTS": "Can harvest your entire contact list.",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Can read your screen and tap buttons for you (high-risk spyware vector).",
    "android.permission.SYSTEM_ALERT_WINDOW": "Can draw fake login overlays on top of other apps.",
    "android.permission.RECORD_AUDIO": "Can record audio through your microphone.",
    "android.permission.ACCESS_FINE_LOCATION": "Can track your exact GPS location.",
}

# Popular apps frequently impersonated by sideloaded APKs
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

@app.post("/scan-apk")
async def scan_apk(file: UploadFile = File(...)):
    try:
        content = await file.read()
        sha256_hash = hashlib.sha256(content).hexdigest()

        apk = APK(content, raw=True)
        app_name = apk.application or file.filename
        pkg = apk.package or "unknown"
        perms = apk.get_permissions() or []

        flags = []
        lower_name = (file.filename or "").lower()
        for brand, real_pkg in KNOWN_APPS.items():
            if brand in lower_name and pkg != real_pkg:
                flags.append({
                    "permission": "FAKE_APP_IMPERSONATION",
                    "reason": f"Filename claims to be '{brand}', but package ID is '{pkg}' instead of '{real_pkg}'."
                })

        for p in perms:
            short_p = p.split(".")[-1]
            if short_p in DANGEROUS_PERMISSIONS:
                flags.append({"permission": short_p, "reason": DANGEROUS_PERMISSIONS[short_p]})

        risk_level = "HIGH" if len(flags) >= 2 else ("MEDIUM" if len(flags) == 1 else "LOW")

        return {
            "app_name": app_name,
            "package_name": pkg,
            "sha256": sha256_hash,
            "risk_level": risk_level,
            "total_permissions": len(perms),
            "flags": flags
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {str(e)}")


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
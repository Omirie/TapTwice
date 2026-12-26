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
async def scan_apk(
    file: UploadFile = File(...),
    expected_type: str = Form("general"),
):
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Please upload a valid .apk file.")

    content = await file.read()
    file_hash = hashlib.sha256(content).hexdigest()

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        apk = APK(tmp_path)
        package_name = apk.package or "Unknown"
        app_name = apk.application or file.filename
        permissions = apk.get_permissions() or []

        flags = []

        # 1. Check dangerous permissions
        for perm in permissions:
            if perm in DANGEROUS_PERMISSIONS:
                flags.append({
                    "permission": perm.split(".")[-1],
                    "reason": DANGEROUS_PERMISSIONS[perm],
                })

        # 2. Check fake-app impersonation
        lower_name = file.filename.lower()
        for keyword, official_pkg in KNOWN_APPS.items():
            if keyword in lower_name and package_name != official_pkg:
                flags.append({
                    "permission": "FAKE_APP_IMPERSONATION",
                    "reason": f"Filename claims to be '{keyword}', but package ID is '{package_name}' instead of '{official_pkg}'.",
                })

        # 3. Determine risk level
        risk_level = "LOW"
        if any(f["permission"] in ("FAKE_APP_IMPERSONATION", "READ_SMS", "RECEIVE_SMS", "BIND_ACCESSIBILITY_SERVICE") for f in flags):
            risk_level = "HIGH"
        elif len(flags) >= 2:
            risk_level = "MEDIUM"

        return {
            "app_name": app_name,
            "package_name": package_name,
            "sha256": file_hash,
            "risk_level": risk_level,
            "total_permissions": len(permissions),
            "flags": flags,
            "all_permissions": permissions,
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to parse APK: {str(e)}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.post("/unwrap-url")
async def unwrap_url(url: str = Form(...)):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=8.0) as client:
            resp = await client.get(url)
            hops = [str(r.url) for r in resp.history] + [str(resp.url)]
            return {
                "original_url": url,
                "final_url": str(resp.url),
                "redirect_count": len(resp.history),
                "hops": hops,
                "status_code": resp.status_code,
            }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not unwrap URL: {str(e)}")
    
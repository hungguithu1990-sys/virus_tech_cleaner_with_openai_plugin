# main.py - Android Deep Scanner Backend (Render)
# requirements.txt: fastapi uvicorn pydantic

from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Optional, Dict

app = FastAPI(title="Android Deep Scanner")

class AppFeature(BaseModel):
    package: str
    app_name: str = ""
    installer: Optional[str] = None
    is_system: bool = False
    hidden_launcher: bool = False
    is_default_launcher: bool = False
    has_accessibility: bool = False
    has_overlay: bool = False
    has_device_admin: bool = False
    has_install_packages: bool = False
    permissions: List[str] = []
    debuggable: bool = False
    target_sdk: int = 0
    cert_sha256: Optional[str] = None
    dex_strings_hit: List[str] = []
    native_libs: List[str] = []
    version_name: str = ""

class ScanRequest(BaseModel):
    apps: List[AppFeature]
    device: Optional[Dict] = None

class AppVerdict(BaseModel):
    package: str
    app_name: str
    score: int
    level: str
    reasons: List[str]

class ScanResponse(BaseModel):
    results: List[AppVerdict]
    summary: Dict

DANGEROUS_PERMS = {
    "android.permission.SYSTEM_ALERT_WINDOW": 12,
    "android.permission.BIND_ACCESSIBILITY_SERVICE": 15,
    "android.permission.READ_SMS": 8,
    "android.permission.RECEIVE_SMS": 8,
    "android.permission.SEND_SMS": 10,
    "android.permission.READ_CALL_LOG": 8,
    "android.permission.RECORD_AUDIO": 6,
    "android.permission.CAMERA": 5,
    "android.permission.READ_CONTACTS": 5,
    "android.permission.REQUEST_INSTALL_PACKAGES": 15,
    "android.permission.READ_PHONE_STATE": 4,
    "android.permission.WRITE_SETTINGS": 10,
    "android.permission.PACKAGE_USAGE_STATS": 8,
    "android.permission.BIND_DEVICE_ADMIN": 15,
    "android.permission.RECEIVE_BOOT_COMPLETED": 5,
    "android.permission.FOREGROUND_SERVICE": 3,
}

SUSPICIOUS_DEX = [
    "powershell", "FromBase64String", "CreateRemoteThread",
    "VirtualAllocEx", "WriteProcessMemory", "LoadLibrary",
    "System.Reflection.Assembly", "certutil -decode",
    "bitsadmin /transfer", "schtasks /create",
    "dexclassloader", "pathclassloader", "dalvik.system",
    "Landroid/accessibilityservice", "AccessibilityService",
    "WindowManager$LayoutParams", "TYPE_APPLICATION_OVERLAY",
    "getDeviceId", "getImei", "getSubscriberId",
]

def score_app(app: AppFeature) -> AppVerdict:
    score = 0
    reasons = []

    if app.installer is None and app.hidden_launcher:
        score += 40; reasons.append("Sideload + ẩn launcher")
    if app.installer is None and app.has_accessibility:
        score += 45; reasons.append("Sideload + Accessibility")
    if app.has_overlay and app.hidden_launcher:
        score += 35; reasons.append("Overlay + ẩn launcher (popup ads)")
    if app.has_device_admin and app.installer is None:
        score += 30; reasons.append("Device Admin + sideload")
    if app.has_install_packages:
        score += 25; reasons.append("REQUEST_INSTALL_PACKAGES")
    if app.debuggable:
        score += 15; reasons.append("Debuggable")
    for perm, w in DANGEROUS_PERMS.items():
        if perm in app.permissions:
            score += w; reasons.append(f"Quyền: {perm.split('.')[-1]}")
    hits = [s for s in app.dex_strings_hit if s.lower() in [x.lower() for x in SUSPICIOUS_DEX]]
    if hits:
        score += 10 * min(len(hits), 5)
        reasons.append(f"DEX: {', '.join(hits[:3])}")
    if app.target_sdk and app.target_sdk < 23:
        score += 12; reasons.append(f"targetSdk cũ ({app.target_sdk})")
    if app.is_system:
        score = max(0, score - 20)
    if app.installer == "com.android.vending":
        score = max(0, score - 10)

    score = min(100, score)
    level = "DANGEROUS" if score >= 60 else ("SUSPICIOUS" if score >= 30 else "CLEAN")
    return AppVerdict(package=app.package, app_name=app.app_name or app.package,
                      score=score, level=level, reasons=reasons)

@app.get("/api/ping")
def ping():
    return {"status": "alive"}

@app.post("/api/scan", response_model=ScanResponse)
def scan(req: ScanRequest):
    results = [score_app(a) for a in req.apps]
    d = sum(1 for r in results if r.level == "DANGEROUS")
    s = sum(1 for r in results if r.level == "SUSPICIOUS")
    c = sum(1 for r in results if r.level == "CLEAN")
    return ScanResponse(results=results,
                        summary={"total": len(results), "dangerous": d, "suspicious": s, "clean": c})

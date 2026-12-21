# main.py
import os, json
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Dict

app = FastAPI(title="Deep Scanner + EmojiBot")

# ================= SCAN MODELS =================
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

# ================= RULE ENGINE =================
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

# ================= ENDPOINTS =================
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

# ================= CHAT =================
class ChatReq(BaseModel):
    text: str

API_TOKEN = os.environ.get("API_TOKEN", "")

def check_token(authorization: str = Header(None)):
    if API_TOKEN and authorization != f"Bearer {API_TOKEN}":
        raise HTTPException(status_code=401, detail="Unauthorized")

@app.post("/api/chat")
def chat(req: ChatReq, authorization: str = Header(None)):
    check_token(authorization)
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        return {"plan": {
            "reply": f"Bạn vừa nói: {req.text}. (Chưa cấu hình OPENAI_API_KEY trên Render)",
            "mood": "thinking",
            "actions": []
        }}
    try:
        from openai import OpenAI
    except ImportError:
        return {"plan": {
            "reply": "Thiếu thư viện openai trên server. Thêm 'openai' vào requirements.txt.",
            "mood": "sad",
            "actions": []
        }}

    client = OpenAI(api_key=api_key)
    prompt = f"""Bạn là trợ lý ảo trên Android. Người dùng nói: "{req.text}"

Chỉ trả về JSON đúng dạng:
{{
  "reply": "câu trả lời ngắn gọn, thân thiện",
  "mood": "happy|sad|angry|thinking|excited|neutral",
  "actions": []
}}

Không giải thích thêm."""

    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
        temperature=0.7,
    )
    plan = json.loads(resp.choices[0].message.content)
    return {"plan": plan}

# ================= MCP (Streamable HTTP) =================
# Mount FastMCP vào FastAPI ở đường dẫn /mcp
try:
    from mcp_server import mcp
    # Sử dụng streamable_http_app nếu có (MCP SDK mới), fallback sse_app
    mcp_app = mcp.streamable_http_app() if hasattr(mcp, "streamable_http_app") else mcp.sse_app()
    app.mount("/mcp", mcp_app)
    print("[MCP] Mounted successfully at /mcp")
except Exception as e:
    print(f"[MCP] Không mount được MCP server: {e}")

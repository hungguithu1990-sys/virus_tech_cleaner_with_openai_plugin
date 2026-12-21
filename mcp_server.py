# mcp_server.py
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("DeepScanner")

@mcp.tool()
def scan_summary(apps: list) -> dict:
    """Tóm tắt danh sách app đã quét: đếm số DANGEROUS/SUSPICIOUS/CLEAN."""
    dangerous = [a for a in apps if str(a.get("level", "")).upper() == "DANGEROUS"]
    suspicious = [a for a in apps if str(a.get("level", "")).upper() == "SUSPICIOUS"]
    clean = [a for a in apps if str(a.get("level", "")).upper() == "CLEAN"]
    return {
        "total": len(apps),
        "dangerous": len(dangerous),
        "suspicious": len(suspicious),
        "clean": len(clean),
        "dangerous_names": [a.get("app_name") or a.get("package") for a in dangerous],
        "suspicious_names": [a.get("app_name") or a.get("package") for a in suspicious],
    }

@mcp.tool()
def ask_mood(text: str) -> dict:
    """Trả về mood cho emoji dựa trên câu người dùng nói."""
    low = (text or "").lower()
    if any(w in low for w in ["vui", "hay", "tốt", "happy", "good"]):
        return {"mood": "happy"}
    if any(w in low for w in ["buồn", "tệ", "sad", "bad"]):
        return {"mood": "sad"}
    if any(w in low for w in ["giận", "khó chịu", "angry"]):
        return {"mood": "angry"}
    if any(w in low for w in ["suy nghĩ", "thinking", "hmm"]):
        return {"mood": "thinking"}
    if any(w in low for w in ["hào hứng", "excited", "wow"]):
        return {"mood": "excited"}
    return {"mood": "neutral"}

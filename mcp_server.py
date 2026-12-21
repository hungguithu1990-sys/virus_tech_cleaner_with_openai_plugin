# mcp_server.py
from mcp.server.fastmcp import FastMCP
import requests, os

mcp = FastMCP("DeepScanner")

@mcp.tool()
def scan_summary(apps: list) -> dict:
    """Tóm tắt số lượng app nguy hiểm từ danh sách đã gửi lên."""
    dangerous = [a for a in apps if a.get("level") == "DANGEROUS"]
    return {"dangerous_count": len(dangerous), "names": [a.get("app_name") for a in dangerous]}

@mcp.tool()
def ask_mood(text: str) -> dict:
    """Trả về mood cho emoji từ câu người dùng nói."""
    low = text.lower()
    if any(w in low for w in ["vui", "hay", "tốt", "happy"]):
        return {"mood": "happy"}
    if any(w in low for w in ["buồn", "tệ", "sad"]):
        return {"mood": "sad"}
    if any(w in low for w in ["giận", "khó chịu", "angry"]):
        return {"mood": "angry"}
    return {"mood": "neutral"}

# Chạy bằng ASGI app
app = mcp.sse_app()

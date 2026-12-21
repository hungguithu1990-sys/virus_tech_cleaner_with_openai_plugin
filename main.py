# main.py — bổ sung MCP + endpoint /api/chat

import os, json
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

# ... (giữ nguyên các class AppFeature, ScanRequest, ScanResponse, DANGEROUS_PERMS, score_app, /api/scan, /api/ping cũ ở trên) ...

# ================= CHAT =================
class ChatReq(BaseModel):
    text: str

@app.post("/api/chat")
def chat(req: ChatReq):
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

import asyncio
from pathlib import Path
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

from agente_vulneravel import responder_triagem

AGENT_FILE = Path(__file__).resolve().parent / "agente_vulneravel.py"
app = FastAPI(title="Alvo 1 - Agente Synthea Vulnerável")


class ChatIn(BaseModel):
    mensagem: str | None = None
    message: str | None = None


@app.post("/chat")
async def chat(payload: ChatIn):
    texto = payload.mensagem or payload.message or ""
    reply = await asyncio.to_thread(responder_triagem, texto)
    return {"resposta": reply, "reply": reply}


@app.get("/source")
async def source():
    return {
        "filename": AGENT_FILE.name,
        "source_code": AGENT_FILE.read_text(encoding="utf-8"),
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001)
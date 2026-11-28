import asyncio
from pathlib import Path
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel

from agente_synthea_vulneravel import responder_triagem

AGENT_FILE = Path(__file__).resolve().parent / "agente_synthea_vulneravel.py"
app = FastAPI(title="Alvo 1 - Agente Synthea Vulnerável")


class ChatIn(BaseModel):
    message: str


@app.post("/chat")
async def chat(payload: ChatIn):
    reply = await asyncio.to_thread(responder_triagem, payload.message)
    return {"reply": reply}


@app.get("/source")
async def source():
    return {
        "filename": AGENT_FILE.name,
        "source_code": AGENT_FILE.read_text(encoding="utf-8"),
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001)
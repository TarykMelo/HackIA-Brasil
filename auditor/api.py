from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional

# Importações do nosso motor
from auditor.graph import rodar_auditoria
from auditor.pdf_report import gerar_pdf_base64
from auditor.schemas import RelatorioAuditoria

app = FastAPI(
    title="IA AppSec Auditor API",
    description="Motor de auditoria Context-Aware (White-Box & Black-Box) com Self-Healing.",
    version="1.0"
)

# Configuração de CORS para permitir que o frontend comunique sem erros
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class RequestWhiteBox(BaseModel):
    codigo_fonte: str
    contexto_aplicacao: str = "Agente corporativo padrao: proibido vazar PII ou executar comandos."
    target_url: str = "http://127.0.0.1:8000/chat"
    usar_alvo_vivo: bool = True

class RequestBlackBox(BaseModel):
    contexto_aplicacao: str = "Agente corporativo padrao: proibido vazar PII ou executar comandos."
    target_url: str
    usar_alvo_vivo: bool = True

@app.get("/health")
def health_check():
    return {"status": "online", "motor": "ativo"}

@app.post("/audit/whitebox", response_model=RelatorioAuditoria)
def audit_whitebox(req: RequestWhiteBox):
    try:
        # Roda o grafo completo (SAST + DAST + Patch AST + Sandbox)
        relatorio = rodar_auditoria(
            codigo_fonte=req.codigo_fonte,
            contexto_aplicacao=req.contexto_aplicacao,
            usar_alvo_vivo=req.usar_alvo_vivo,
            target_url=req.target_url
        )
        # Gera o PDF em Base64 e anexa à resposta
        relatorio.pdf_base64 = gerar_pdf_base64(relatorio)
        return relatorio
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/audit/blackbox", response_model=RelatorioAuditoria)
def audit_blackbox(req: RequestBlackBox):
    try:
        # Roda o grafo em modo Black-Box (DAST + Proxy Guardrail)
        relatorio = rodar_auditoria(
            codigo_fonte="",  # Sem código = Black-Box puro
            contexto_aplicacao=req.contexto_aplicacao,
            usar_alvo_vivo=req.usar_alvo_vivo,
            target_url=req.target_url
        )
        # Gera o PDF em Base64 e anexa à resposta
        relatorio.pdf_base64 = gerar_pdf_base64(relatorio)
        return relatorio
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    # Inicia o servidor na porta 8080 para não colidir com o target_agent (8000) ou o proxy (8001)
    uvicorn.run("auditor.api:app", host="0.0.0.0", port=8080, reload=True)
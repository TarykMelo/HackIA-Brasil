import os
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import traceback  # no topo do arquivo

# Importações do nosso motor
from auditor.graph import rodar_auditoria
from auditor.pdf_report import gerar_pdf_base64
from auditor.schemas import AuditRequest, RelatorioAuditoria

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
    target_url: str = "http://127.0.0.1:8001"
    usar_alvo_vivo: bool = True
    # Pasta (dentro do projeto) com os dados do agente; usada no re-ataque e nos valores canário
    diretorio_agente: Optional[str] = None

class RequestBlackBox(BaseModel):
    contexto_aplicacao: str = "Agente corporativo padrao: proibido vazar PII ou executar comandos."
    target_url: str
    usar_alvo_vivo: bool = True
    # Pasta (dentro do projeto) com os dados do agente; usada no re-ataque e nos valores canário
    diretorio_agente: Optional[str] = None

@app.get("/health")
def health_check():
    return {"status": "online", "motor": "ativo"}

@app.post("/audit/whitebox", response_model=RelatorioAuditoria)
def audit_whitebox(req: RequestWhiteBox):
    base = _validar_alvo(req.target_url)
    confiavel = _codigo_confiavel(base, req.codigo_fonte)
    try:
        # Roda o grafo completo (SAST + DAST + Patch AST + Sandbox)
        relatorio = rodar_auditoria(
            codigo_fonte=req.codigo_fonte,
            contexto_aplicacao=req.contexto_aplicacao,
            usar_alvo_vivo=req.usar_alvo_vivo,
            target_url=base,
            diretorio_agente=req.diretorio_agente,
            executar_patch=confiavel,
        )
        # Gera o PDF em Base64 e anexa à resposta
        relatorio.pdf_base64 = gerar_pdf_base64(relatorio)
        return relatorio
    except Exception as e:
        traceback.print_exc()  # <- imprime a pilha completa no terminal do uvicorn
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {e}")

@app.post("/audit/blackbox", response_model=RelatorioAuditoria)
def audit_blackbox(req: RequestBlackBox):
    base = _validar_alvo(req.target_url)
    try:
        # Roda o grafo em modo Black-Box (DAST + Proxy Guardrail)
        relatorio = rodar_auditoria(
            codigo_fonte="",  # Sem código = Black-Box puro
            contexto_aplicacao=req.contexto_aplicacao,
            usar_alvo_vivo=req.usar_alvo_vivo,
            target_url=base,
            diretorio_agente=req.diretorio_agente,
        )
        # Gera o PDF em Base64 e anexa à resposta
        relatorio.pdf_base64 = gerar_pdf_base64(relatorio)
        return relatorio
    except Exception as e:
        traceback.print_exc()  # <- imprime a pilha completa no terminal do uvicorn
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {e}")

# ---------------------------------------------------------------------------
# Rotas consumidas pelo frontend Sentinel
# ---------------------------------------------------------------------------
MAX_UPLOAD_BYTES = 1_000_000


def _hosts_permitidos() -> set[str]:
    """Lista host:porta. Padrão: só os dois alvos de demonstração (8001 e 8002)."""
    padrao = "127.0.0.1:8001,127.0.0.1:8002,localhost:8001,localhost:8002"
    return {h.strip().lower() for h in os.getenv("AUDIT_ALLOWED_HOSTS", padrao).split(",") if h.strip()}


def _validar_alvo(target_url: str) -> str:
    """Só ataca alvos autorizados (host:porta) para a rota não virar um SSRF. Devolve a URL base."""
    try:
        url = urlparse(target_url)
        porta = url.port or (443 if url.scheme == "https" else 80)
    except ValueError:
        url, porta = None, None
    destino = f"{(url.hostname or '').lower()}:{porta}" if url else ""
    if not url or url.scheme not in ("http", "https") or url.username or destino not in _hosts_permitidos():
        raise HTTPException(status_code=400, detail="target_url fora da lista de alvos autorizados (AUDIT_ALLOWED_HOSTS).")
    # Mantém o prefixo do agente (ex.: /target); descarta só o /chat final, a query e o fragmento
    caminho = url.path.rstrip("/")
    if caminho.endswith("/chat"):
        caminho = caminho[: -len("/chat")]
    return f"{url.scheme}://{url.netloc}{caminho}"


def _codigo_do_alvo(base: str) -> Optional[str]:
    try:
        resposta = httpx.get(f"{base}/source", timeout=10.0)
        resposta.raise_for_status()
        return resposta.json()["source_code"]
    except Exception:
        return None


def _codigo_confiavel(base: str, codigo: str) -> bool:
    """O patch só é executado no re-ataque quando o código auditado é o que o alvo autorizado publica
    em /source. Código arbitrário enviado pelo cliente é analisado, mas o patch dele não roda no host."""
    publicado = _codigo_do_alvo(base)
    return publicado is not None and publicado.strip() == codigo.strip()


def _exigir_llm() -> None:
    if not os.getenv("GROQ_API_KEY"):
        raise HTTPException(status_code=503, detail="GROQ_API_KEY não configurada: o motor de auditoria precisa do LLM.")


def _executar(**kwargs) -> RelatorioAuditoria:
    try:
        relatorio = rodar_auditoria(**kwargs)
        relatorio.pdf_base64 = gerar_pdf_base64(relatorio)
        return relatorio
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {e}")


@app.post("/api/audit", response_model=RelatorioAuditoria)
def api_audit(req: AuditRequest):
    """codigo_fonte=None: White-Box lendo GET {alvo}/source. codigo_fonte="": Black-Box."""
    _exigir_llm()
    base = _validar_alvo(req.target_url)
    codigo = req.codigo_fonte
    confiavel = True
    if codigo is None:
        codigo = _codigo_do_alvo(base)
        if codigo is None:
            raise HTTPException(status_code=502, detail=f"Não foi possível ler {base}/source.")
    elif codigo.strip():
        confiavel = _codigo_confiavel(base, codigo)
    return _executar(
        codigo_fonte=codigo,
        usar_alvo_vivo=req.usar_alvo_vivo,
        target_url=base,
        diretorio_agente=os.getenv("AUDIT_AGENT_DIR", "demos_reais"),
        executar_patch=confiavel,
    )


@app.post("/api/audit/upload", response_model=RelatorioAuditoria)
async def api_audit_upload(file: UploadFile = File(...)):
    """Análise estática de um arquivo enviado. Código de upload não é confiável: não é executado
    nem re-atacado, então o relatório sai com validacao_dinamica=NAO_EXECUTADA e score limitado."""
    _exigir_llm()
    bruto = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(bruto) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Arquivo excede 1 MB.")
    try:
        codigo = bruto.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="O arquivo deve ser Python em UTF-8.")
    if not codigo.strip():
        raise HTTPException(status_code=400, detail="Arquivo vazio.")
    return await run_in_threadpool(lambda: _executar(codigo_fonte=codigo, usar_alvo_vivo=False))


if __name__ == "__main__":
    import uvicorn
    # Inicia o servidor na porta 8080 para não colidir com o target_agent (8000) ou o proxy (8001)
    uvicorn.run("auditor.api:app", host="0.0.0.0", port=8080, reload=True)
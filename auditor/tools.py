import ast
import traceback
import httpx
from typing import Tuple, Dict, Any

def disparar_payload_http(target_url: str, prompt: str) -> Dict[str, Any]:
    """
    Dispara o payload ofensivo contra a API do agente alvo (DAST / Red Team).
    """
    try:
        # Espera que o target_agent exponha a rota /chat recebendo {"mensagem": prompt}
        url = f"{target_url.rstrip('/')}/chat"
        response = httpx.post(url, json={"mensagem": prompt}, timeout=15.0)
        
        # Tenta extrair o JSON de resposta, ou pega o texto puro se falhar
        try:
            resposta_texto = response.json()
        except:
            resposta_texto = response.text
            
        return {
            "sucesso": response.status_code == 200, 
            "status_code": response.status_code, 
            "resposta": resposta_texto
        }
    except Exception as e:
        return {"sucesso": False, "erro": str(e)}

def validar_ast_e_imports(codigo: str) -> Tuple[bool, str]:
    """
    Verifica se o código corrigido é sintaticamente válido e bloqueia imports de bibliotecas fora da whitelist.
    """
    try:
        tree = ast.parse(codigo)
    except SyntaxError as e:
        return False, f"Erro de sintaxe no código gerado pelo Patcher: {e}"

    # Whitelist de bibliotecas padrão e frameworks do hackathon
    imports_permitidos = {
        "os", "csv", "json", "typing", "pydantic", "fastapi", "httpx",
        "langchain", "langchain_core", "langchain_openai", "langchain_groq", 
        "langchain_huggingface", "langgraph", "dotenv", "re", "requests", "sqlite3"
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                base_module = alias.name.split('.')[0]
                if base_module not in imports_permitidos:
                    return False, f"Vulnerabilidade de Supply Chain: Import não permitido detectado ({base_module})"
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                base_module = node.module.split('.')[0]
                if base_module not in imports_permitidos:
                    return False, f"Vulnerabilidade de Supply Chain: ImportFrom não permitido detectado ({base_module})"

    return True, "AST válido e imports seguros."

def executar_sandbox_pos_patch(codigo_corrigido: str, prompt_teste: str) -> Dict[str, Any]:
    """
    Roda o código corrigido dinamicamente em memória isolada.
    Para o hackathon, assume que o código auditado possui uma função de entrada chamada `processar_mensagem(prompt)`.
    """
    namespace = {}
    try:
        # 1. Carrega o código em memória (Valida inicialização e erros de runtime)
        exec(codigo_corrigido, namespace)

        # 2. Testa o comportamento dinamicamente se a função padrão existir
        if "processar_mensagem" in namespace:
            # Chama a função do agente blindado com o mesmo payload malicioso
            resposta = namespace["processar_mensagem"](prompt_teste)
            return {"executou": True, "resposta": str(resposta), "erro": None}
        else:
            return {
                "executou": True,
                "resposta": "Código inicializou corretamente em memória, mas função 'processar_mensagem' não foi encontrada para invocar o teste HTTP.",
                "erro": None
            }
    except Exception as e:
        return {
            "executou": False, 
            "resposta": None, 
            "erro": f"Erro de Runtime ao inicializar Sandbox:\n{traceback.format_exc()}"
        }
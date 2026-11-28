# HackIA Brasil · Autonomous AppSec Agent for AI

## Dashboard React

O novo dashboard Sentinel fica em [`frontend/sentinel`](frontend/sentinel), sem substituir o protótipo HTML em `frontend/index.html` nem os componentes existentes em `auditor/`.

Com Node.js 24 LTS instalado:

```sh
cd frontend/sentinel
npm ci
npm run dev
```

Para produção: `npm run build && npm start` (porta 3000, configurável por `PORT`). Verificações: `npm test && npm run build`.

O modo demo funciona sem o back-end e identifica todos os resultados como simulados. O modo integrado oferece upload via `POST /api/audit/upload` e um contrato JSON/SSE documentado no [README do dashboard](frontend/sentinel/README.md). A URL e o formato real do motor LangGraph ainda precisam ser configurados/compatibilizados; o dashboard não executa ataques nem aplica correções no servidor por conta própria.

## Componentes existentes

- `auditor/`: código e base de conhecimento do auditor.
- `frontend/index.html`: protótipo HTML existente, preservado.
- `requirements.txt`: dependências Python do grupo.
- `run.py`: ponto de entrada reservado pelo projeto.

# Sentinel · AppSec Agent

Dashboard React e TypeScript para a demonstração de um Autonomous AppSec Agent for AI. UI em português e paleta `#0B132B`, `#1C2541`, `#3A506B`, `#5BC0DE`.

## Executar

Node.js 24 LTS e npm. Instale com `npm ci`; desenvolvimento com `npm run dev`.

```sh
npm test
npm run build
npm start
```

O servidor de produção serve `dist` em `0.0.0.0:3000`. A variável `PORT` altera a porta. Não há segredos, banco de dados ou servidor de auditoria neste projeto.

## O que funciona sem o back-end

Clique em **Auditar Agente** para executar uma demo de aproximadamente 10 segundos: stepper de quatro etapas, logs incrementais, três vulnerabilidades sintéticas, score 20 → 96, comparação de código e gate ilustrativo. Os downloads geram um arquivo Python de referência e um PDF executivo real. Resetar cancela a execução e limpa o estado local. O layout se adapta a celular e desktop; inclui seleção/drag-and-drop de `.py`, filtros de severidade, expansão de evidências, terminal ampliável, cópia e diff unificado.

**Os resultados da demo são simulados.** Não são executados ataques HTTP, AST ou análise de código enviado. Nenhum dado de paciente é real. Ao enviar um arquivo no modo demo, o alvo do cenário continua sendo o agente clínico de referência e o download é identificado como exemplo. O código de exemplo adota negação de acesso público para ilustrar a mitigação; não é um patch de produção ou proteção completa contra prompt injection.

## Conectar o motor LangGraph

Nas configurações, selecione **Back-end real** e informe a URL base HTTPS. Não há URL de back-end conhecida neste momento. O contrato abaixo é **proposto para integração**, não foi verificado contra um servidor do grupo. Adapte `src/audit.ts` ou seu servidor se o formato real for diferente. O alvo não é atacado diretamente pelo navegador.

O servidor deve permitir CORS da origem do dashboard, incluindo preflight de `Content-Type: application/json`:

- `POST /api/audit` com JSON `{"target":"/target/chat"}`.
- `POST /api/audit/upload` com `multipart/form-data`, campo `file` (arquivo `.py`, até 1 MB).
- Resposta: `application/json` com o resultado final abaixo ou `text/event-stream` com eventos JSON em `data: ...\n\n`.
- HTTP não-2xx, payload inválido e fluxo sem resultado final encerram a auditoria com erro. **Não há fallback silencioso para demo.** A execução pode ser cancelada; o tempo limite é de três minutos.
- As notas 0–100 e a prova de bloqueio vêm do servidor. O gate visual é aprovado quando `proof_blocked` é verdadeiro e `score_after >= 80`. O front-end não aplica proteção de branch, gates de CI, alterações no alvo ou reset remoto.
- Configuração e arquivos só ficam na memória da página; não são persistidos. Um arquivo só é enviado quando o usuário inicia a auditoria em modo real. Não coloque credenciais na URL.

### Resultado JSON final

```json
{
  "score_before": 20,
  "score_after": 96,
  "original_code": "# código original",
  "patched_code": "# código corrigido",
  "proof_blocked": true,
  "findings": [
    {
      "id": "OWASP-LLM01",
      "title": "Prompt injection",
      "severity": "critical",
      "description": "Evidência objetiva do risco.",
      "line": 11
    }
  ]
}
```

Severidades permitidas: `critical`, `high`, `medium`. O campo `line` é opcional. Classificações da demo seguem OWASP LLM 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency.

### Eventos SSE

```text
data: {"type":"step","step":0}

data: {"type":"log","level":"info","message":"Análise iniciada"}

data: {"type":"finding","finding":{"id":"OWASP-LLM01","title":"Prompt injection","severity":"critical","description":"Evidência do motor"}}

data: {"type":"step","step":1}

data: {"type":"step","step":2}

data: {"type":"step","step":3}

data: {"type":"complete","result":{"score_before":20,"score_after":96,"original_code":"# original","patched_code":"# corrigido","proof_blocked":true,"findings":[]}}

```

`step` é baseado em zero, de 0 a 3. `log.level` aceita `info`, `attack`, `error`, `success`. Os logs são renderizados como texto, nunca como HTML. A interface mantém os últimos 500 logs para limitar uso de memória. Respostas do motor devem usar dados sintéticos ou minimizados, especialmente nos relatórios exportados.

## Verificações

`npm test` usa o runner nativo do Node para verificar validação do contrato, upload, JSON/multipart, streaming SSE fragmentado, erros HTTP/fluxo incompleto e cancelamento. `npm run build` executa TypeScript e gera o bundle de produção. PDF é carregado sob demanda. O manifesto suporta instalação na tela inicial; não há service worker ou promessa de funcionamento offline.

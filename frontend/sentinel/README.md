# Sentinel · AppSec Agent

Dashboard React e TypeScript para a demonstração de um Autonomous AppSec Agent for AI. UI em português e paleta `#0B132B`, `#1C2541`, `#3A506B`, `#5BC0DE`.

## Executar

Node.js 24 LTS e npm. Instale com `npm ci`; desenvolvimento com `npm run dev`.

- `/`: landing page com exemplos para baixar e duas opções: **Iniciar demonstração** roda o cenário fictício no dashboard; **Analisar meu código** aceita um `.py` de até 1 MB e abre o dashboard com o arquivo pronto para pré-análise local.
- `/auditoria`: dashboard existente. O link **Abrir dashboard** leva a essa rota sem iniciar ou trocar a análise.

Alternar entre as páginas na mesma aba mantém a seleção de arquivo e a auditoria em andamento.

```sh
npm test
npm run build
npm start
```

O servidor de produção serve `dist` em `0.0.0.0:3000`. A variável `PORT` altera a porta. Não há segredos, banco de dados ou servidor de auditoria neste projeto.

## O que funciona sem o back-end

Clique em **Auditar Agente** para executar uma demo de aproximadamente 23 segundos: stepper de quatro etapas, logs incrementais, três vulnerabilidades sintéticas, score 20 → 96, comparação de código e gate ilustrativo. Os downloads geram um arquivo Python de referência e um PDF executivo real. Resetar cancela a execução e limpa o estado local. O layout se adapta a celular e desktop; inclui seleção/drag-and-drop de `.py`, filtros de severidade, expansão de evidências, terminal ampliável, cópia e diff unificado.

**O cenário clínico é simulado.** Seus scores 20 → 96 são valores fixos do roteiro, não medições de segurança. Um único cenário sintético de exposição e bloqueio ilustra três categorias de risco. Nenhum paciente é real e não são executados ataques HTTP ou validação AST. A referência Python preserva a consulta ao próprio prontuário e o encaminhamento ao agente, mas exige contexto confiável criado pela autenticação do servidor e adaptação da fábrica do executor. O teste local verifica acesso autorizado, negação anônima e isolamento entre pacientes; não comprova segurança do alvo remoto.

**Upload funciona também sem back-end.** O arquivo real passa por heurísticas de texto locais para execução dinâmica, comandos do sistema, acesso a dados e chamadas ao agente. Esses indícios podem ter falsos positivos e omissões; não são exploração confirmada. O diff mostra a fonte recebida e um modelo explícito de bloqueio por padrão que desativa o original como comentários — não preserva sua funcionalidade e não é um patch automático. Nada é executado ou enviado à rede. O score ilustrativo é `max(0, 100 - 40*críticas - 25*altas - 10*médias)`; o score posterior não aumenta e o gate fica pendente, pois não há prova dinâmica. Não encontrar padrões não significa que o arquivo é seguro.

## Conectar o motor LangGraph

Nas configurações, selecione **Back-end real** e informe a URL base HTTPS. Não há URL de back-end conhecida neste momento. O contrato abaixo é **proposto para integração**, não foi verificado contra um servidor do grupo. Adapte `src/audit.ts` ou seu servidor se o formato real for diferente. O alvo não é atacado diretamente pelo navegador.

O servidor deve permitir CORS da origem do dashboard, incluindo preflight de `Content-Type: application/json`:

- `POST /api/audit` com JSON `{"target":"/target/chat"}`.
- `POST /api/audit/upload` com `multipart/form-data`, campo `file` (arquivo `.py`, até 1 MB).
- Resposta: `application/json` com o resultado final abaixo ou `text/event-stream` com eventos JSON em `data: ...\n\n`.
- HTTP não-2xx, payload inválido e fluxo sem resultado final encerram a auditoria com erro. **Não há fallback silencioso para demo.** A execução pode ser cancelada; o tempo limite é de três minutos.
- As notas 0–100 e a prova de bloqueio vêm do servidor. O gate visual é aprovado quando `proof_blocked` é verdadeiro e `score_after >= 80`. O front-end não aplica proteção de branch, gates de CI, alterações no alvo ou reset remoto.
- Resultados, fonte, logs e configuração ficam em `sessionStorage`, apenas nesta aba, para recuperação após recarregar. **Resetar Demo** apaga a cópia local; o objeto File precisa ser selecionado novamente para uma nova execução. Uma execução em andamento não é retomada silenciosamente: a interface informa a interrupção e preserva as evidências parciais. Falhas/quota do armazenamento são tratadas sem derrubar a interface. Um arquivo só é enviado à rede quando o usuário inicia a auditoria em modo real. Não coloque credenciais na URL. Use HTTPS para servidores remotos; HTTP só é aceito em loopback durante desenvolvimento.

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

`npm test` usa o runner nativo do Node para verificar validação do contrato, upload, JSON/multipart, streaming SSE fragmentado, erros HTTP/fluxo incompleto e cancelamento. `npm run build` executa TypeScript e gera o bundle de produção. A biblioteca PDF é incluída no carregamento inicial, evitando dependência de um chunk tardio após uma perda de conexão. O HTML mostra uma tela de carregamento antes do React; o servidor comprime HTML, CSS e JavaScript. A demo e os downloads podem continuar após a página já ter carregado, mas o manifesto não inclui service worker nem garante abertura offline. O comparador calcula alterações reais e limita a prévia a 500 linhas por arquivo; os downloads continuam completos. O Python exportado pode ser bloqueado pelo navegador: a interface confirma somente a solicitação de download, não sua conclusão; copiar o código é uma alternativa.

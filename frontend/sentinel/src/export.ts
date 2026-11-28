import { PDFDocument, StandardFonts, rgb } from 'pdf-lib'
import type { AuditResult } from './audit'

export async function exportPdf(
  result: AuditResult,
  demo: boolean,
  target: string,
  evidence: string[] = [],
) {
  const localFile = demo && target !== '/target/chat'
  const pdf = await PDFDocument.create()
  const font = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  let page = pdf.addPage([595, 842]),
    y = 790
  const safe = (text: string) => text.replace(/[^\x20-\x7E\u00A0-\u00FF]/g, '-')
  const line = (text: string, size = 11, heading = false) => {
    const words = safe(text).split(/\s+/)
    let row = ''
    const flush = () => {
      if (y < 60) {
        page = pdf.addPage([595, 842])
        y = 790
      }
      page.drawText(row, {
        x: 48,
        y,
        size,
        font: heading ? bold : font,
        color: rgb(0.07, 0.12, 0.23),
      })
      y -= size + 9
      row = ''
    }
    for (const word of words) {
      if (
        (heading ? bold : font).widthOfTextAtSize(`${row} ${word}`, size) >
          495 &&
        row
      )
        flush()
      row += `${row ? ' ' : ''}${word}`
    }
    if (row) flush()
  }
  line('SENTINEL / APPSEC AGENT', 12, true)
  y -= 16
  line('Relatório executivo de segurança', 23, true)
  line(new Date().toLocaleString('pt-BR'))
  y -= 12
  line(
    demo
      ? localFile
        ? 'PRÉ-ANÁLISE LOCAL - heurísticas sobre o arquivo; sem execução.'
        : 'MODO DEMONSTRATIVO - resultados simulados, dados fictícios.'
      : 'AUDITORIA INTEGRADA - resultados recebidos do back-end.',
    11,
    true,
  )
  if (demo)
    line(
      'Este documento não comprova auditoria, validação AST, segurança do alvo ou aprovação real de Pull Request. Arquivos locais recebem apenas heurísticas de texto e um modelo não funcional; não são executados.',
    )
  line(`Alvo selecionado: ${target}`)
  if (demo && !localFile)
    line('Cenário analisado na demonstração: agente clínico de referência.')
  y -= 14
  line('Resumo da execução', 16, true)
  line(
    `Nota anterior: ${result.score_before}/100 | Nota posterior: ${result.score_after}/100`,
  )
  line(
    `Prova de bloqueio: ${result.proof_blocked ? 'confirmada' : 'não confirmada'}${demo ? ' (simulada)' : ''}`,
  )
  line(
    `Gate: ${localFile ? 'pendente: sem prova dinâmica' : result.proof_blocked && result.score_after >= 80 ? 'aprovado' : 'bloqueado'}${demo ? ' (simulado)' : ''}`,
  )
  line('Como interpretar os scores', 13, true)
  line(
    demo
      ? localFile
        ? 'Índice ilustrativo: máximo entre zero e 100 - (40 por indício crítico + 25 por alto + 10 por médio). O score posterior é mantido: nenhuma redução de risco foi verificada. Ausência de padrões não comprova segurança.'
        : '20 e 96 são valores fixos do roteiro clínico, não uma pontuação calculada ou uma medição de segurança. Um único cenário sintético de exposição e bloqueio ilustra três categorias de risco.'
      : 'Scores e prova são fornecidos pelo back-end. A metodologia de pontuação não é informada por este contrato; confirme-a com o responsável pelo motor. O front-end aprova a prévia do gate apenas com prova verdadeira e score posterior >= 80.',
  )
  y -= 14
  line('Vulnerabilidades identificadas', 16, true)
  for (const f of result.findings) {
    line(`${f.id} | ${f.title}`, 12, true)
    line(
      `Severidade: ${f.severity === 'critical' ? 'CRÍTICA' : f.severity === 'high' ? 'ALTA' : 'MÉDIA'}`,
    )
    line(f.description)
    if (f.line) {
      line(`Referência: ${target}, linha ${f.line}.`, 10)
      const sourceLine = result.original_code.split(/\r\n|\r|\n/)[f.line - 1]
      if (sourceLine) line(`Trecho: ${sourceLine.trim().slice(0, 180)}`, 10)
    }
    line(
      demo
        ? localFile
          ? 'Evidência: correspondência textual no código. Não houve execução, exploração ou validação AST.'
          : 'Evidência: fixture clínica simulada; os logs abaixo não são respostas HTTP reais.'
        : 'Evidência: achado informado pelo back-end; confirme a reprodução no ambiente de destino.',
      10,
    )
    line(
      `Encaminhamento sugerido: ${f.severity === 'critical' ? 'Engenharia backend + Segurança' : f.severity === 'high' ? 'Engenharia backend + responsável por dados' : 'Equipe de agentes'}. Responsável nominal e data: a definir pelo time. Critério de prazo sugerido: corrigir e validar antes de produção.`,
      10,
    )
    y -= 8
  }
  if (!result.findings.length)
    line(
      'Nenhum padrão detectado. A cobertura é limitada e não comprova ausência de vulnerabilidades.',
    )
  y -= 10
  line('Registro de evidências da execução', 16, true)
  if (!evidence.length)
    line(
      'Não há logs anexados. Solicite evidências reproduzíveis ao responsável pelo motor.',
    )
  for (const entry of evidence.slice(-25)) line(entry.slice(0, 500), 9)
  if (demo && !localFile)
    line(
      'Validação sugerida no servidor: acesso anônimo negado; paciente autorizado continua consultando seu próprio registro; consulta de outro CPF negada mesmo sob instruções adversárias. Não se trata de teste executado no alvo remoto.',
      10,
    )
  line('Recomendações e próximos passos', 16, true)
  line(
    'Revisar o patch, aplicar autenticação e autorização por paciente e executar os testes no ambiente de destino antes do deploy. O front-end não altera o alvo nem aplica gates no provedor Git.',
  )
  if (demo)
    line(
      localFile
        ? 'O modelo local desativa o código original como comentários e bloqueia a entrada. Não preserva a funcionalidade do agente e não é um patch de produção.'
        : 'A referência clínica mantém uma consulta autorizada e o envio ao agente, mas exige contexto confiável criado pelo servidor e adaptação da fábrica do executor. Não é um patch de produção.',
    )
  const bytes = await pdf.save()
  return new Uint8Array(bytes).buffer
}

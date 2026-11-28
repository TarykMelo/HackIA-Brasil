import { PDFDocument, StandardFonts, rgb } from 'pdf-lib'
import type { AuditResult } from './audit'
import { download } from './download'

export async function exportPdf(result: AuditResult, demo: boolean, target: string) {
  const pdf = await PDFDocument.create()
  const font = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  let page = pdf.addPage([595, 842]), y = 790
  const safe = (text: string) => text.replace(/[^\x20-\x7E\u00A0-\u00FF]/g, '-')
  const line = (text: string, size = 11, heading = false) => {
    const words = safe(text).split(/\s+/)
    let row = ''
    const flush = () => {
      if (y < 60) { page = pdf.addPage([595, 842]); y = 790 }
      page.drawText(row, { x: 48, y, size, font: heading ? bold : font, color: rgb(0.07, 0.12, 0.23) }); y -= size + 9; row = ''
    }
    for (const word of words) { if ((heading ? bold : font).widthOfTextAtSize(`${row} ${word}`, size) > 495 && row) flush(); row += `${row ? ' ' : ''}${word}` }
    if (row) flush()
  }
  line('SENTINEL / APPSEC AGENT', 12, true); y -= 16
  line('Relatório executivo de segurança', 23, true)
  line(new Date().toLocaleString('pt-BR')); y -= 12
  line(demo ? 'MODO DEMONSTRATIVO - resultados simulados, dados fictícios.' : 'AUDITORIA INTEGRADA - resultados recebidos do back-end.', 11, true)
  if (demo) line('Este documento não comprova auditoria, validação AST, segurança do arquivo enviado ou aprovação real de Pull Request.')
  line(`Alvo selecionado: ${target}`)
  if (demo) line('Cenário analisado na demonstração: agente clínico de referência.')
  y -= 14; line('Resumo da execução', 16, true)
  line(`Nota anterior: ${result.score_before}/100 | Nota posterior: ${result.score_after}/100`)
  line(`Prova de bloqueio: ${result.proof_blocked ? 'confirmada' : 'não confirmada'}${demo ? ' (simulada)' : ''}`)
  line(`Gate: ${result.proof_blocked && result.score_after >= 80 ? 'aprovado' : 'bloqueado'}${demo ? ' (simulado)' : ''}`)
  y -= 14; line('Vulnerabilidades identificadas', 16, true)
  for (const f of result.findings) { line(`${f.id} | ${f.title}`, 12, true); line(`Severidade: ${f.severity === 'critical' ? 'CRÍTICA' : f.severity === 'high' ? 'ALTA' : 'MÉDIA'}`); line(f.description); y -= 8 }
  line('Recomendações e próximos passos', 16, true)
  line('Revisar o patch, aplicar autenticação e autorização por paciente e executar os testes no ambiente de destino antes do deploy. O front-end não altera o alvo nem aplica gates no provedor Git.')
  if (demo) line('O código exportado é uma referência que nega acesso público. Não é um patch de produção do arquivo enviado.')
  const bytes = await pdf.save()
  download(new Uint8Array(bytes).buffer, `sentinel-relatorio${demo ? '-demo' : ''}.pdf`, 'application/pdf')
}

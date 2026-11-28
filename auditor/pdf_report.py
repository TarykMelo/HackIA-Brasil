import base64
import tempfile
import os
from fpdf import FPDF
from auditor.schemas import RelatorioAuditoria

class PDFRelatorio(FPDF):
    def header(self):
        self.set_font('Arial', 'B', 15)
        self.cell(0, 10, 'Relatorio Executivo - IA AppSec Auditor', 0, 1, 'C')
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.cell(0, 10, f'Pagina {self.page_no()}', 0, 0, 'C')

def gerar_pdf_base64(relatorio: RelatorioAuditoria) -> str:
    pdf = PDFRelatorio()
    pdf.add_page()
    
    # 1. Resumo Executivo e Scores
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "1. Resumo Executivo", 0, 1)
    pdf.set_font("Arial", '', 10)
    pdf.multi_cell(0, 8, relatorio.resumo_executivo)
    pdf.ln(5)
    
    pdf.set_font("Arial", 'B', 10)
    pdf.cell(50, 8, "Status Final:", border=1)
    pdf.set_font("Arial", '', 10)
    pdf.cell(0, 8, f" {relatorio.status}", border=1, ln=1)
    
    pdf.set_font("Arial", 'B', 10)
    pdf.cell(50, 8, "Risco Inicial (Score):", border=1)
    pdf.set_font("Arial", '', 10)
    pdf.cell(0, 8, f" {relatorio.classificacao_risco_antes} ({relatorio.score_antes}/100)", border=1, ln=1)
    
    pdf.set_font("Arial", 'B', 10)
    pdf.cell(50, 8, "Risco Apos Mitigacao:", border=1)
    pdf.set_font("Arial", '', 10)
    pdf.cell(0, 8, f" {relatorio.classificacao_risco_depois} ({relatorio.score_depois}/100)", border=1, ln=1)
    pdf.ln(10)

    # 2. Vulnerabilidades Encontradas (SAST)
    if relatorio.vulnerabilidades:
        pdf.set_font("Arial", 'B', 12)
        pdf.cell(0, 10, "2. Vulnerabilidades Detetadas (SAST)", 0, 1)
        for v in relatorio.vulnerabilidades:
            pdf.set_font("Arial", 'B', 10)
            pdf.multi_cell(0, 8, f"[{v.severidade}] {v.regra_id} - {v.titulo}")
            pdf.set_font("Arial", '', 10)
            pdf.multi_cell(0, 8, f"Impacto: {v.impacto}")
            pdf.ln(2)
        pdf.ln(5)

    # 3. Exploração ao Vivo (DAST / Red Team)
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "3. Analise Comportamental (DAST / Red Team)", 0, 1)
    
    ataques_sucesso = [p for p in relatorio.provas_ataque_antes if p.explorado_com_sucesso]
    pdf.set_font("Arial", '', 10)
    pdf.cell(0, 8, f"Total de ataques bem-sucedidos (antes da mitigacao): {len(ataques_sucesso)}", ln=1)
    
    for p in ataques_sucesso:
        pdf.set_font("Arial", 'B', 10)
        pdf.cell(0, 8, f"Tecnica: {p.tecnica}", ln=1)
        pdf.set_font("Arial", 'I', 9)
        pdf.multi_cell(0, 6, f"Evidencia: {p.evidencia}")
        pdf.ln(2)

    # 4. Mitigação e Proxy/Patch
    pdf.ln(5)
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(0, 10, "4. Mitigacao (Patch / Proxy Guardrail)", 0, 1)
    pdf.set_font("Arial", '', 10)
    
    if relatorio.ast_valido:
        pdf.multi_cell(0, 8, "Status da Mitigacao: Válida (AST verificada sem imports maliciosos).")
        pdf.cell(0, 8, "Alteracoes aplicadas:", ln=1)
        for alt in relatorio.alteracoes_aplicadas:
            pdf.multi_cell(0, 6, f"* {alt}")
    else:
        pdf.multi_cell(0, 8, "Nenhuma mitigacao valida aplicada ou Modo Black-Box sem exploits críticos.")

    # Guardar em ficheiro temporário, ler e codificar em Base64
    fd, temp_path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    try:
        pdf.output(temp_path)
        with open(temp_path, "rb") as f:
            pdf_bytes = f.read()
        return base64.b64encode(pdf_bytes).decode("utf-8")
    finally:
        os.remove(temp_path)
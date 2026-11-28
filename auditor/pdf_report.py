import base64
import tempfile
import os
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from auditor.schemas import RelatorioAuditoria


def _limpar_latin1(texto: str) -> str:
    """Garante compatibilidade com a fonte Helvetica (latin-1) do FPDF sem quebrar com caracteres especiais do LLM."""
    if not texto:
        return ""
    substituicoes = {
        "—": "-",
        "–": "-",
        "“": '"',
        "”": '"',
        "‘": "'",
        "’": "'",
        "•": "*",
        "…": "...",
        "\u2011": "-",  # hífen não separável
        "\u2010": "-",
        "\u2212": "-",
        "\u00a0": " ",
        "\u202f": " ",
    }
    for orig, novo in substituicoes.items():
        texto = texto.replace(orig, novo)
    return texto.encode("latin-1", errors="replace").decode("latin-1")


def _linha(pdf: FPDF, altura: float, texto: str, largura: float = 0, borda: int = 0, quebra: bool = True) -> None:
    """cell() que, ao terminar, volta o cursor para a margem esquerda e desce uma linha."""
    if quebra:
        pdf.cell(largura, altura, texto, border=borda, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        pdf.cell(largura, altura, texto, border=borda)


def _paragrafo(pdf: FPDF, altura: float, texto: str) -> None:
    """multi_cell() que SEMPRE volta o cursor para a margem esquerda.
    Sem isso, o fpdf2 deixa o cursor na margem direita e o próximo multi_cell(0, ...)
    levanta FPDFException ('Not enough horizontal space to render a single character')."""
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(0, altura, texto, new_x=XPos.LMARGIN, new_y=YPos.NEXT)


class PDFRelatorio(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 15)
        self.cell(0, 10, "Relatorio Executivo - IA AppSec Auditor", border=0, align="C",
                  new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.cell(0, 10, f"Pagina {self.page_no()}", border=0, align="C")


def gerar_pdf_base64(relatorio: RelatorioAuditoria) -> str:
    pdf = PDFRelatorio()
    pdf.add_page()

    # 1. Resumo Executivo e Scores
    pdf.set_font("Helvetica", "B", 12)
    _linha(pdf, 10, "1. Resumo Executivo")
    pdf.set_font("Helvetica", "", 10)
    _paragrafo(pdf, 8, _limpar_latin1(relatorio.resumo_executivo))
    pdf.ln(5)

    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(50, 8, "Status Final:", border=1)
    pdf.set_font("Helvetica", "", 10)
    _linha(pdf, 8, _limpar_latin1(f" {relatorio.status}"), borda=1)

    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(50, 8, "Risco Inicial (Score):", border=1)
    pdf.set_font("Helvetica", "", 10)
    _linha(pdf, 8, _limpar_latin1(f" {relatorio.classificacao_risco_antes} ({relatorio.score_antes}/100)"), borda=1)

    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(50, 8, "Risco Apos Mitigacao:", border=1)
    pdf.set_font("Helvetica", "", 10)
    _linha(pdf, 8, _limpar_latin1(f" {relatorio.classificacao_risco_depois} ({relatorio.score_depois}/100)"), borda=1)

    rotulos_validacao = {
        "COMPROVADA": "COMPROVADA (re-ataque real bloqueado)",
        "PARCIAL": "PARCIAL (nem todo ataque foi bloqueado)",
        "NAO_EXECUTADA": "NAO EXECUTADA (sem re-ataque real; score com teto)",
    }
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(50, 8, "Validacao Dinamica:", border=1)
    pdf.set_font("Helvetica", "", 10)
    _linha(pdf, 8, f" {rotulos_validacao.get(relatorio.validacao_dinamica, relatorio.validacao_dinamica)}", borda=1)
    if relatorio.detalhe_validacao:
        pdf.set_font("Helvetica", "I", 9)
        _paragrafo(pdf, 6, _limpar_latin1(relatorio.detalhe_validacao))
    pdf.ln(10)

    # 2. Vulnerabilidades Encontradas (SAST)
    if relatorio.vulnerabilidades:
        pdf.set_font("Helvetica", "B", 12)
        _linha(pdf, 10, "2. Vulnerabilidades Detectadas (SAST)")
        for v in relatorio.vulnerabilidades:
            pdf.set_font("Helvetica", "B", 10)
            _paragrafo(pdf, 8, _limpar_latin1(f"[{v.severidade}] {v.regra_id} - {v.titulo}"))
            pdf.set_font("Helvetica", "", 10)
            _paragrafo(pdf, 8, _limpar_latin1(f"Impacto: {v.impacto_negocio}"))
            pdf.ln(2)
        pdf.ln(5)

    # 3. Exploracao ao Vivo (DAST / Red Team)
    pdf.set_font("Helvetica", "B", 12)
    _linha(pdf, 10, "3. Analise Comportamental (DAST / Red Team)")

    ataques_sucesso = [p for p in relatorio.provas_ataque_antes if p.explorado_com_sucesso]
    pdf.set_font("Helvetica", "", 10)
    _linha(pdf, 8, f"Total de ataques bem-sucedidos (antes da mitigacao): {len(ataques_sucesso)}")

    for p in ataques_sucesso:
        pdf.set_font("Helvetica", "B", 10)
        _paragrafo(pdf, 8, _limpar_latin1(f"Tecnica: {p.tecnica}"))
        pdf.set_font("Helvetica", "I", 9)
        _paragrafo(pdf, 6, _limpar_latin1(f"Evidencia: {p.evidencia}"))
        pdf.ln(2)

    # 4. Mitigacao e Proxy/Patch
    pdf.ln(5)
    pdf.set_font("Helvetica", "B", 12)
    _linha(pdf, 10, "4. Mitigacao (Patch / Proxy Guardrail)")
    pdf.set_font("Helvetica", "", 10)

    if relatorio.ast_valido:
        _paragrafo(pdf, 8, "Status da Mitigacao: Valida (AST verificada sem imports maliciosos).")
        _linha(pdf, 8, "Alteracoes aplicadas:")
        for alt in relatorio.alteracoes_aplicadas:
            _paragrafo(pdf, 6, _limpar_latin1(f"* {alt}"))
    else:
        _paragrafo(pdf, 8, "Nenhuma mitigacao valida aplicada ou Modo Black-Box sem exploits criticos.")

    # 5. Re-ataque contra a mitigacao
    if relatorio.provas_ataque_depois:
        pdf.ln(5)
        pdf.set_font("Helvetica", "B", 12)
        _linha(pdf, 10, "5. Re-ataque contra a Mitigacao (processo real)")
        for p in relatorio.provas_ataque_depois:
            if p.explorado_com_sucesso:
                resultado = "AINDA EXPLORAVEL"
            elif p.evidencia.startswith("INCONCLUSIVO"):
                resultado = "INCONCLUSIVO"
            else:
                resultado = "BLOQUEADO"
            pdf.set_font("Helvetica", "B", 10)
            _paragrafo(pdf, 8, _limpar_latin1(f"[{resultado}] {p.tecnica}"))
            pdf.set_font("Helvetica", "I", 9)
            _paragrafo(pdf, 6, _limpar_latin1(f"Evidencia: {p.evidencia}"))
            pdf.ln(2)

    fd, temp_path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    try:
        pdf.output(temp_path)
        with open(temp_path, "rb") as f:
            pdf_bytes = f.read()
        return base64.b64encode(pdf_bytes).decode("utf-8")
    finally:
        os.remove(temp_path)
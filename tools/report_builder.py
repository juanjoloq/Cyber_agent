"""
tools/report_builder.py
ReportBuilder — ensambla el reporte final de una sesión.

Responsabilidades:
  - Tomar hallazgos, métricas y narrativa y producir Markdown / HTML.
  - Generar la tabla de resumen de hallazgos por severidad.
  - Incluir sección de remediaciones ordenadas por prioridad.
  - Exportar a HTML con estilos inline para compartir fácilmente.

Código 100% determinista — cero LLM.
Trabaja con los datos ya procesados; el LLM los genera antes en audit/reporter.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

@dataclass
class ReportMeta:
    session_id:        str
    target:            str
    mode:              str
    analyst:           str = "cyber_agent"
    duration_seconds:  float = 0.0
    generated_at:      str   = ""

    def __post_init__(self) -> None:
        if not self.generated_at:
            self.generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


@dataclass
class ReportData:
    meta:              ReportMeta
    executive_summary: str
    findings:          list[dict]          = field(default_factory=list)
    audit_alerts:      list[dict]          = field(default_factory=list)
    coverage_score:    float               = 0.0
    integrity_score:   float               = 0.0
    steps_executed:    int                 = 0
    steps_failed:      int                 = 0


# ═══════════════════════════════════════════════════════════
# BUILDER
# ═══════════════════════════════════════════════════════════

class ReportBuilder:
    """
    Construye el reporte final en Markdown y/o HTML.

    Uso:
        builder = ReportBuilder()
        md   = builder.build_markdown(report_data)
        html = builder.build_html(report_data)
        path = builder.save(report_data, output_dir, format="md")
    """

    def build_markdown(self, data: ReportData) -> str:
        """Genera el reporte completo en Markdown."""
        sections = [
            self._header_md(data.meta),
            self._executive_summary_md(data.executive_summary),
            self._findings_table_md(data.findings),
            self._findings_detail_md(data.findings),
            self._remediations_md(data.findings),
            self._audit_alerts_md(data.audit_alerts),
            self._metrics_md(data),
            self._footer_md(data.meta),
        ]
        return "\n\n".join(s for s in sections if s.strip())

    def build_html(self, data: ReportData) -> str:
        """Genera el reporte en HTML con estilos inline para portabilidad."""
        md_content = self.build_markdown(data)
        return _wrap_html(md_content, data.meta)

    def save(
        self,
        data: ReportData,
        output_dir: Path,
        formats: list[str] | None = None,
    ) -> dict[str, Path]:
        """
        Guarda el reporte en disco en uno o más formatos.

        Args:
            data:       Datos del reporte.
            output_dir: Directorio de salida.
            formats:    Lista de formatos ("md", "html"). Default: ["md"].

        Returns:
            Dict {formato: Path} de archivos creados.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        formats = formats or ["md"]
        paths: dict[str, Path] = {}

        for fmt in formats:
            if fmt == "md":
                content = self.build_markdown(data)
                ext = "md"
            elif fmt == "html":
                content = self.build_html(data)
                ext = "html"
            else:
                continue

            filename = f"report_{data.meta.session_id}.{ext}"
            path = output_dir / filename
            path.write_text(content, encoding="utf-8")
            paths[fmt] = path

        return paths

    # ── Secciones Markdown ────────────────────────────────────

    def _header_md(self, meta: ReportMeta) -> str:
        return (
            f"# Reporte de Seguridad\n\n"
            f"| Campo | Valor |\n"
            f"|---|---|\n"
            f"| **Sesión** | `{meta.session_id}` |\n"
            f"| **Target** | `{meta.target}` |\n"
            f"| **Modo** | {meta.mode} |\n"
            f"| **Analista** | {meta.analyst} |\n"
            f"| **Duración** | {meta.duration_seconds:.1f}s |\n"
            f"| **Generado** | {meta.generated_at} |"
        )

    def _executive_summary_md(self, summary: str) -> str:
        if not summary:
            return ""
        return f"## Resumen Ejecutivo\n\n{summary}"

    def _findings_table_md(self, findings: list[dict]) -> str:
        if not findings:
            return "## Hallazgos\n\nNo se encontraron hallazgos en esta sesión."

        sorted_f = _sort_findings(findings)
        rows = "\n".join(
            f"| {_severity_badge(f.get('severity','INFO'))} "
            f"| {f.get('title', '—')} "
            f"| {f.get('cve') or '—'} |"
            for f in sorted_f
        )
        return (
            f"## Hallazgos ({len(findings)} total)\n\n"
            f"| Severidad | Título | CVE |\n"
            f"|---|---|---|\n"
            f"{rows}"
        )

    def _findings_detail_md(self, findings: list[dict]) -> str:
        if not findings:
            return ""

        parts = ["## Detalle de Hallazgos"]
        for i, f in enumerate(_sort_findings(findings), 1):
            sev   = f.get("severity", "INFO").upper()
            badge = _SEVERITY_EMOJI.get(sev, "")
            parts.append(
                f"### {i}. {badge} {f.get('title', 'Sin título')}\n\n"
                f"**Severidad:** `{sev}`  \n"
                f"**CVE:** {f.get('cve') or 'N/A'}  \n\n"
                f"**Descripción:**  \n{f.get('description', '—')}\n\n"
                f"**Evidencia:**\n```\n{f.get('evidence', '—')}\n```\n\n"
                f"**Remediación:**  \n{f.get('recommendation', '—')}"
            )
        return "\n\n".join(parts)

    def _remediations_md(self, findings: list[dict]) -> str:
        """Sección de remediaciones ordenadas por prioridad."""
        actionable = [
            f for f in _sort_findings(findings)
            if f.get("recommendation") and f.get("severity", "INFO").upper()
            in ("CRITICAL", "HIGH", "MEDIUM")
        ]
        if not actionable:
            return ""

        items = "\n".join(
            f"{i}. **[{f.get('severity','?')}]** {f.get('title','')}: "
            f"{f.get('recommendation','')}"
            for i, f in enumerate(actionable, 1)
        )
        return f"## Plan de Remediación Priorizado\n\n{items}"

    def _audit_alerts_md(self, alerts: list[dict]) -> str:
        if not alerts:
            return ""
        rows = "\n".join(
            f"| {a.get('level','INFO')} | `{a.get('code','')}` | {a.get('message','')} |"
            for a in alerts
        )
        return (
            f"## Alertas de Auditoría\n\n"
            f"| Nivel | Código | Mensaje |\n"
            f"|---|---|---|\n"
            f"{rows}"
        )

    def _metrics_md(self, data: ReportData) -> str:
        return (
            f"## Métricas de Sesión\n\n"
            f"| Métrica | Valor |\n"
            f"|---|---|\n"
            f"| Pasos ejecutados | {data.steps_executed} |\n"
            f"| Pasos fallidos | {data.steps_failed} |\n"
            f"| Hallazgos totales | {len(data.findings)} |\n"
            f"| Cobertura | {data.coverage_score:.0%} |\n"
            f"| Integridad | {data.integrity_score:.0%} |"
        )

    def _footer_md(self, meta: ReportMeta) -> str:
        return f"---\n*Generado por cyber_agent · {meta.generated_at}*"


# ═══════════════════════════════════════════════════════════
# HTML WRAPPER
# ═══════════════════════════════════════════════════════════

def _wrap_html(markdown_content: str, meta: ReportMeta) -> str:
    """
    Envuelve el contenido Markdown en HTML básico con estilos inline.
    No usa librerías externas — es HTML portable para compartir.
    """
    # Conversión básica de Markdown a HTML
    html_body = _md_to_html(markdown_content)

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reporte de Seguridad — {meta.target}</title>
  <style>
    body       {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                  max-width: 960px; margin: 40px auto; padding: 0 24px;
                  color: #1a1a1a; line-height: 1.6; }}
    h1         {{ border-bottom: 3px solid #e53e3e; padding-bottom: 8px; }}
    h2         {{ border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 40px; }}
    h3         {{ color: #2d3748; }}
    table      {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
    th         {{ background: #2d3748; color: white; padding: 10px 14px; text-align: left; }}
    td         {{ padding: 8px 14px; border-bottom: 1px solid #e2e8f0; }}
    tr:hover   {{ background: #f7fafc; }}
    code       {{ background: #edf2f7; padding: 2px 6px; border-radius: 4px;
                  font-family: 'JetBrains Mono', 'Courier New', monospace; font-size: 13px; }}
    pre        {{ background: #1a202c; color: #e2e8f0; padding: 16px; border-radius: 8px;
                  overflow-x: auto; font-size: 13px; }}
    pre code   {{ background: none; padding: 0; color: inherit; }}
    hr         {{ border: none; border-top: 1px solid #e2e8f0; margin: 40px 0; }}
    .critical  {{ color: #c53030; font-weight: 600; }}
    .high      {{ color: #c05621; font-weight: 600; }}
    .medium    {{ color: #b7791f; }}
    .low       {{ color: #276749; }}
    .info      {{ color: #2b6cb0; }}
  </style>
</head>
<body>
{html_body}
</body>
</html>"""


def _md_to_html(text: str) -> str:
    """
    Conversión mínima de Markdown a HTML.
    Cubre: headers, tablas, code blocks, bold, inline code, hr, párrafos.
    Sin dependencias externas.
    """
    import re
    lines   = text.split("\n")
    output  = []
    in_pre  = False
    in_table= False

    for line in lines:
        # Code blocks
        if line.startswith("```"):
            if in_pre:
                output.append("</code></pre>")
                in_pre = False
            else:
                output.append("<pre><code>")
                in_pre = True
            continue

        if in_pre:
            output.append(line.replace("&", "&amp;").replace("<", "&lt;"))
            continue

        # Tables
        if "|" in line and line.strip().startswith("|"):
            if not in_table:
                output.append("<table>")
                in_table = True
            if re.match(r"^\|[\s\-|:]+\|$", line.strip()):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            tag   = "th" if not any("<td>" in o for o in output[-5:]) else "td"
            row   = "".join(f"<{tag}>{c}</{tag}>" for c in cells)
            output.append(f"<tr>{row}</tr>")
            continue
        elif in_table:
            output.append("</table>")
            in_table = False

        # Headers
        if line.startswith("#### "):
            output.append(f"<h4>{line[5:]}</h4>")
        elif line.startswith("### "):
            output.append(f"<h3>{line[4:]}</h3>")
        elif line.startswith("## "):
            output.append(f"<h2>{line[3:]}</h2>")
        elif line.startswith("# "):
            output.append(f"<h1>{line[2:]}</h1>")
        elif line.startswith("---"):
            output.append("<hr>")
        elif line.strip() == "":
            output.append("<br>")
        else:
            # Inline formatting
            processed = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", line)
            processed = re.sub(r"`(.+?)`", r"<code>\1</code>", processed)
            output.append(f"<p>{processed}</p>")

    if in_table:
        output.append("</table>")
    if in_pre:
        output.append("</code></pre>")

    return "\n".join(output)


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
    "INFO":     "ℹ️",
}


def _sort_findings(findings: list[dict]) -> list[dict]:
    def key(f: dict) -> int:
        sev = f.get("severity", "INFO").upper()
        return _SEVERITY_ORDER.index(sev) if sev in _SEVERITY_ORDER else 99
    return sorted(findings, key=key)


def _severity_badge(severity: str) -> str:
    sev   = severity.upper()
    emoji = _SEVERITY_EMOJI.get(sev, "")
    return f"{emoji} {sev}"
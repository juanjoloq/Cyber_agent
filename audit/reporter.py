"""
audit/reporter.py

AuditReporter — genera el reporte final
consolidado de la sesión.

VERSIÓN HARDENED:
- Reporter grounded
- No contradice findings
- Riesgo determinista
- Filtro de findings inválidos
- Markdown solo con findings válidos
- Anti alucinación del resumen ejecutivo
"""

from __future__ import annotations
from datetime import (datetime, timezone,)
from pathlib import Path
from audit.scanner import (AuditReport, AlertLevel,)
from agent.personalities import (build_personality,)
from config.settings import (settings,)
from services.llm.factory import (BaseLLM, get_llm,)
from services.memory import (MemoryService, )

# ═══════════════════════════
# CONSTANTES
# ═══════════════════════════

_SEVERITY_ORDER = [
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
]

_SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🟢",
    "INFO": "ℹ️",
}

_REQUIRED_FIELDS = {
    "title",
    "severity",
    "description",
    "evidence",
    "recommendation",
}

_VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO",
}


# ═══════════════════════════
# REPORTER
# ═══════════════════════════

class AuditReporter:
    """
    Genera el reporte final
    de auditoría.
    Uso:
    reporter =
        AuditReporter(memory)
    path, summary =
        await reporter.generate(audit)
    """

    def __init__(self, memory: MemoryService, llm: BaseLLM | None = None, ) -> None:
        self._memory = memory
        self._llm = (llm or get_llm())
        self._system = (build_personality("reporter"))

    async def generate(self, audit: AuditReport, ) -> tuple[Path, str]:
        """
        Genera reporte completo
        y lo persiste.
        """
        raw_findings = (self._memory.get_findings())
        findings = [f for f in raw_findings if _is_valid_finding(f)]
        
        # 1. Resumen grounded
        narrative = (await self._generate_narrative(audit, findings,))

        # 2. Markdown
        markdown = (_build_markdown(audit, findings, narrative,))

        # 3. Persistencia
        path = self._save(audit.session_id, markdown,)

        return (path, narrative,)

    async def _generate_narrative(self, audit: AuditReport, findings: list[dict], ) -> str:
        """
        Resumen ejecutivo
        grounded.
        El LLM SOLO resume.
        Nunca inventa.
        """

        severity_count = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        }

        for f in findings:
            sev = str(f.get("severity", "INFO",)).upper()
            if (sev in severity_count):
                severity_count[sev] += 1

        # Riesgo determinista
        if severity_count["CRITICAL"]:
            overall_risk = ("CRITICAL")
        elif severity_count["HIGH"]:
            overall_risk = ("HIGH")
        elif severity_count["MEDIUM"]:
            overall_risk = ("MEDIUM")
        elif severity_count["LOW"]:
            overall_risk = ("LOW")
        else:
            overall_risk = ("INFO")

        findings_summary = (_format_findings_for_llm(findings))
        alerts_summary = (_format_alerts_for_llm(audit))
        
        prompt = f"""
Eres un auditor técnico.

Tu trabajo es SOLO
resumir resultados
REALES del análisis.

NO puedes contradecir
hallazgos reales.

DATOS REALES

Target:
{audit.target}

Pasos ejecutados:
{audit.steps_executed}

Pasos fallidos:
{audit.steps_failed}

Cobertura:
{audit.coverage_score:.0%}

Integridad:
{audit.integrity_score:.0%}

RIESGO REAL:
{overall_risk}

SEVERIDADES REALES:

CRITICAL:
{severity_count["CRITICAL"]}

HIGH:
{severity_count["HIGH"]}

MEDIUM:
{severity_count["MEDIUM"]}

LOW:
{severity_count["LOW"]}

INFO:
{severity_count["INFO"]}

ALERTAS:
{alerts_summary}

HALLAZGOS:
{findings_summary}

REGLAS CRÍTICAS
(OBLIGATORIAS)

1. PROHIBIDO
inventar hallazgos.

2. PROHIBIDO
inventar CVEs.

3. PROHIBIDO decir:

"Sin hallazgos críticos"

si existen findings
CRITICAL o HIGH.

4. Debes basarte
EXCLUSIVAMENTE
en los findings
proporcionados.

5. Si no existen
hallazgos:
indicarlo claramente.

6. Mencionar
hallazgos críticos
y su impacto real.

7. Mencionar
máximo 3 acciones
prioritarias.

8. Máximo
220 palabras.

9. Usa esta
estructura:

### 1. Alcance
y resultado general

### 2. Hallazgos
relevantes e impacto

### 3. Acciones
prioritarias

No uses markdown
de tablas.
""".strip()

        return self._llm.generate(prompt, system=self._system,)
    # ──────────────────────
    # PERSISTENCIA
    # ──────────────────────

    def _save(self, session_id: str, content: str,) -> Path:
        settings.reports_dir.mkdir(parents=True, exist_ok=True,)

        path = (settings.reports_dir / f"{session_id}.md")
        path.write_text(content, encoding="utf-8", )

        return path


# ═══════════════════════════
# MARKDOWN BUILDER
# ═══════════════════════════

def _build_markdown(audit: AuditReport, findings: list[dict], narrative: str,) -> str:

    now = (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    sections = []

    valid_findings = [f for f in findings if _is_valid_finding(f)]

    # ──────────────────────
    # HEADER
    # ──────────────────────

    sections.append(
        f"# Reporte de Seguridad\n\n"

        f"| Campo | Valor |\n"
        f"|---|---|\n"

        f"| **Sesión** "
        f"| `{audit.session_id}` |\n"

        f"| **Target** "
        f"| `{audit.target}` |\n"

        f"| **Fecha** "
        f"| {now} |\n"

        f"| **Cobertura** "
        f"| {audit.coverage_score:.0%} |\n"

        f"| **Integridad** "
        f"| {audit.integrity_score:.0%} |\n"
    )

    # ──────────────────────
    # RESUMEN
    # ──────────────────────

    sections.append(
        "## Resumen Ejecutivo\n\n"
        f"{narrative}\n"
    )
    
        # ──────────────────────
    # TABLA DE HALLAZGOS
    # ──────────────────────

    if valid_findings:

        sorted_findings = sorted(valid_findings, key=lambda f: _SEVERITY_ORDER.index( f.get("severity", "INFO",).upper())
            if (f.get("severity", "INFO",).upper() in _SEVERITY_ORDER)
            else 99
        )

        rows = "\n".join(
            (
                f"| "
                f"{_SEVERITY_EMOJI.get(  # noqa
                    f.get(
                        'severity',
                        'INFO'
                    ).upper(),
                    ''
                )} "
                f"{f.get('severity','INFO')} "
                f"| "
                f"{f.get('title', '—')} "
                f"| "
                f"{f.get('cve') or '—'} "
                f"|"
            )
            for f
            in sorted_findings
        )

        sections.append(
            f"## Hallazgos "
            f"({len(valid_findings)} total)\n\n"

            f"| Severidad "
            f"| Título "
            f"| CVE |\n"

            f"|---|---|---|\n"

            f"{rows}\n"
        )

        # ──────────────────
        # DETALLE HALLAZGOS
        # ──────────────────

        sections.append(
            "## Detalle "
            "de Hallazgos\n"
        )

        for i, f in enumerate(sorted_findings, 1,):

            sev = str(f.get("severity", "INFO",)).upper()
            emoji = (_SEVERITY_EMOJI.get(sev, ""))

            sections.append(
                f"### "
                f"{i}. "
                f"{emoji} "
                f"{f.get('title', 'Sin título')}\n\n"

                f"**Severidad:** "
                f"{sev}  \n"

                f"**CVE:** "
                f"{f.get('cve') or 'N/A'}  \n\n"

                f"**Descripción:**  \n"
                f"{f.get('description', '—')}\n\n"

                f"**Evidencia:**  \n"
                f"```\n"
                f"{f.get('evidence', '—')}\n"
                f"```\n\n"

                f"**Remediación:**  \n"
                f"{f.get('recommendation', '—')}\n"
            )

    else:
        sections.append(
            "## Hallazgos\n\n"
            "No se encontraron "
            "hallazgos válidos "
            "en esta sesión.\n"
        )

    # ──────────────────────
    # ALERTAS DE AUDITORÍA
    # ──────────────────────

    if audit.alerts:

        alert_rows = "\n".join(
            (
                f"| "
                f"{a.level.value} "
                f"| "
                f"`{a.code}` "
                f"| "
                f"{a.message} "
                f"|"
            )
            for a
            in audit.alerts
        )

        sections.append(
            "## Alertas "
            "de Auditoría\n\n"

            "| Nivel "
            "| Código "
            "| Mensaje |\n"

            "|---|---|---|\n"

            f"{alert_rows}\n"
        )

    # ──────────────────────
    # MÉTRICAS
    # ──────────────────────

    sections.append(
        "## Métricas "
        "de Sesión\n\n"

        "| Métrica "
        "| Valor |\n"

        "|---|---|\n"

        f"| Pasos planificados "
        f"| {audit.steps_planned} |\n"

        f"| Pasos ejecutados "
        f"| {audit.steps_executed} |\n"

        f"| Pasos fallidos "
        f"| {audit.steps_failed} |\n"

        f"| Hallazgos totales "
        f"| {audit.findings_total} |\n"

        f"| Hallazgos inválidos "
        f"| {audit.findings_invalid} |\n"

        f"| Hallazgos válidos "
        f"| {len(valid_findings)} |\n"

        f"| Cobertura "
        f"| {audit.coverage_score:.0%} |\n"

        f"| Integridad "
        f"| {audit.integrity_score:.0%} |\n"
    )
    
        # ──────────────────────
    # FOOTER
    # ──────────────────────

    sections.append(
        "---\n"
        f"*Generado "
        f"automáticamente "
        f"por cyber_agent "
        f"· {now}*\n"
    )

    return "\n".join(sections)

# ═══════════════════════════
# HELPERS LLM
# ═══════════════════════════

def _format_findings_for_llm(findings: list[dict],) -> str:

    if not findings:
        return ("Sin hallazgos.")

    lines = []

    for f in findings:

        severity = str(f.get("severity", "INFO",)).upper()
        
        title = str(f.get("title","",)).strip()

        description = str(f.get("description", "",)).strip()

        evidence = str(f.get("evidence", "",)).strip()

        cve = (f.get("cve") or "N/A")

        lines.append(
            f"[{severity}] "
            f"{title}\n"
            f"Descripción: "
            f"{description[:180]}\n"
            f"Evidencia: "
            f"{evidence[:180]}\n"
            f"CVE: {cve}\n"
        )
        
    return "\n".join(lines)


def _format_alerts_for_llm(audit: AuditReport, ) -> str:

    if not audit.alerts:
        return ("Sin alertas.")

    errors = [a for a in audit.alerts
        if (a.level == AlertLevel.ERROR)
    ]

    warnings = [a for a in audit.alerts
        if (a.level == AlertLevel.WARNING)
    ]

    parts = []

    if errors:
        parts.append(
            f"ERRORES "
            f"({len(errors)}): "
            + ", ".join(a.code for a in errors)
        )

    if warnings:

        parts.append(
            f"ADVERTENCIAS "
            f"({len(warnings)}): "
            + ", ".join(a.code for a in warnings)
        )

    return "\n".join(parts)


# ═══════════════════════════
# VALIDACIÓN
# ═══════════════════════════

def _is_valid_finding(finding: dict,) -> bool:

    if not isinstance(finding, dict, ):
        return False

    missing = (_REQUIRED_FIELDS - finding.keys())

    if missing:
        return False

    title = str(finding.get("title", "",)).strip()

    if (not title or title == "—" or title.lower() == "sin título"):
        return False

    description = str(finding.get("description", "",)).strip()

    if (not description or description == "—"):
        return False

    evidence = str(finding.get("evidence", "",)).strip()

    if not evidence:
        return False

    recommendation = str(finding.get("recommendation", "",)).strip()

    if not recommendation:
        return False

    severity = str(finding.get("severity","INFO",)).upper()

    if (severity not in _VALID_SEVERITIES):
        return False

    return True
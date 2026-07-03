"""
skills/remediation/remediation.py
RemediationSkill — genera el plan de remediación completo y accionable.

Es el último skill del pipeline del agente principal.
Sintetiza TODOS los hallazgos de la sesión en pasos concretos y priorizados.
"""

from __future__ import annotations

from pathlib import Path

from services.llm.factory import BaseLLM, get_llm


# ── Carga del SKILL.md ────────────────────────────────────────
_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Severidades ordenadas para priorización
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class RemediationSkill:
    """
    Skill de remediación del agente principal.

    Flujo:
        run(params)
          ├─ 1. Agrupa y prioriza todos los hallazgos de la sesión
          ├─ 2. _build_prompt() → arma el prompt con el resumen priorizado
          └─ 3. LLM.generate_json() → plan de remediación con quick wins + comandos
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm = llm or get_llm()

    async def run(self, params: dict) -> dict:
        """
        Genera el plan de remediación para todos los hallazgos de la sesión.

        Args:
            params: Dict con:
                - target (str)
                - findings (list[dict]): Todos los hallazgos acumulados.
                - recon_output (dict): Output de recon (OS, versiones, puertos).
                - context (str): Contexto adicional.

        Returns:
            Dict con plan priorizado, quick wins, comandos exactos y verificación.
        """
        target       = params.get("target", "")
        findings     = params.get("findings", [])
        recon_output = params.get("recon_output", {})
        context      = params.get("context", "")

        if not target:
            return _empty_result("No se proporcionó target.")

        # Priorizar hallazgos por severidad
        sorted_findings = _sort_by_severity(findings)

        prompt = _build_prompt(target, sorted_findings, recon_output, context)

        result = self._llm.generate_json(
            prompt,
            system=_SKILL_MD,
            fallback=_empty_result("LLM no retornó JSON válido."),
        )

        # Calcular tiempo estimado de remediación
        estimated_hours = _estimate_hours(result.get("output", {}))
        result.setdefault("metadata", {}).update({
            "target":                      target,
            "total_findings_addressed":    len(findings),
            "estimated_remediation_hours": estimated_hours,
        })

        return result


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_prompt(
    target: str,
    findings: list[dict],
    recon_output: dict,
    context: str,
) -> str:
    # Bloque de hallazgos priorizados
    if findings:
        findings_block = "\n".join(
            f"  [{f.get('severity','INFO')}] {f.get('title','')}\n"
            f"    CVE: {f.get('cve') or 'N/A'} | "
            f"Evidencia: {f.get('evidence','')[:100]}\n"
            f"    Descripción: {f.get('description','')[:150]}"
            for f in findings[:20]
        )
    else:
        findings_block = "  Sin hallazgos detectados — genera recomendaciones preventivas."

    # Info del entorno detectado en recon
    os_info   = recon_output.get("os_guess", "")
    ports     = recon_output.get("open_ports", [])
    env_block = ""
    if os_info or ports:
        services = ", ".join(
            f"{p.get('service','')} {p.get('version','')}".strip()
            for p in ports[:8]
        )
        env_block = (
            f"\nEntorno detectado:\n"
            f"  OS: {os_info or 'desconocido'}\n"
            f"  Servicios: {services or 'ninguno detectado'}\n"
        )

    context_block = f"\nContexto de sesión:\n{context}" if context else ""

    # Estadísticas para el LLM
    counts   = _count_by_severity(findings)
    stats    = " | ".join(f"{sev}: {n}" for sev, n in counts.items() if n > 0)
    stats_block = f"\nResumen de hallazgos: {stats}" if stats else ""

    return f"""
Ejecuta el skill de remediación (remediation).

Target: {target}
{stats_block}
{env_block}

Hallazgos priorizados (CRITICAL → LOW):
{findings_block}
{context_block}

Instrucciones:
1. Genera quick_wins para los hallazgos CRITICAL y HIGH — máximo 1 hora de trabajo.
2. Incluye comandos EXACTOS adaptados al OS y software detectado (no genéricos).
3. Cada remediación debe tener un paso de verificación concreto.
4. Agrupa los hallazgos similares en una sola remediación cuando tenga sentido.
5. short_term: cambios que requieren una ventana de mantenimiento (1-7 días).
6. long_term: cambios arquitectónicos o de proceso (semanas).
7. Si no hay hallazgos, genera un checklist preventivo de endurecimiento.

Genera el JSON siguiendo exactamente el formato del SKILL.md.
Los comandos deben ser copy-paste ready.
""".strip()


def _sort_by_severity(findings: list[dict]) -> list[dict]:
    def key(f: dict) -> int:
        sev = f.get("severity", "INFO").upper()
        return _SEVERITY_ORDER.index(sev) if sev in _SEVERITY_ORDER else 99
    return sorted(findings, key=key)


def _count_by_severity(findings: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _estimate_hours(output: dict) -> int:
    """Estimación rápida de horas basada en los items de remediación."""
    quick  = len(output.get("quick_wins", []))
    short  = len(output.get("short_term", []))
    long_  = len(output.get("long_term", []))
    return quick + (short * 4) + (long_ * 16)


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "quick_wins":  [],
            "short_term":  [],
            "long_term":   [],
            "summary":     reason,
        },
        "metadata": {"error": reason},
    }
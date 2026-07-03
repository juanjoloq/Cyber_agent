"""
subagents/hardening/skills/patch_advisor/patch_advisor.py
PatchAdvisorSkill — plan de parches y remediaciones priorizado.

Es el skill de cierre del pipeline hardening.
Sintetiza TODOS los hallazgos de la sesión en un plan de acción
ordenado por impacto y agrupado por urgencia.

Flujo:
    run(params)
      ├─ 1. PlanOrganizer.organize()  → agrupa y prioriza hallazgos (determinista)
      ├─ 2. _build_prompt()           → contexto completo para el LLM
      └─ 3. LLM.generate_json()       → plan con comandos, verificación y rollback
"""

from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.hardening.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

_SEVERITY_ORDER  = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_URGENCY_MAP     = {
    "CRITICAL": "immediate",
    "HIGH":     "short_term",
    "MEDIUM":   "medium_term",
    "LOW":      "long_term",
    "INFO":     "long_term",
}
_EFFORT_MAP      = {
    "CRITICAL": "< 1 hora",
    "HIGH":     "2-4 horas",
    "MEDIUM":   "4-8 horas",
    "LOW":      "1-2 días",
}


@dataclass
class OrganizedFinding:
    """Hallazgo clasificado por urgencia y prioridad."""
    finding:  dict
    urgency:  str   # immediate | short_term | medium_term | long_term
    priority: int   # 1 = más urgente dentro de su categoría


class PatchAdvisorSkill:
    """
    Skill de plan de parches del subagente hardening.

    Recibe todos los hallazgos acumulados de la sesión y genera
    el plan de remediación definitivo con comandos ejecutables.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("hardener")

    async def run(self, params: dict) -> dict:
        """
        Genera el plan de parches priorizado.

        Args:
            params: Dict con:
                - target (str)
                - findings (list[dict]): Todos los hallazgos de la sesión.
                - recon_output (dict): Output de recon (OS, ports, versions).
                - config_issues (list[dict]): Output de config_hardener (opcional).
                - cve_findings (list[dict]): Output de cve_lookup (opcional).
                - context (str)

        Returns:
            Dict con plan de acción categorizado por urgencia.
        """
        target        = params.get("target", "")
        findings      = params.get("findings", [])
        recon_output  = params.get("recon_output", {})
        config_issues = params.get("config_issues", [])
        cve_findings  = params.get("cve_findings", [])
        context       = params.get("context", "")

        if not target:
            return _empty_result("No se proporcionó target.")

        # Combinar todos los hallazgos disponibles
        all_findings = _merge_findings(findings, config_issues, cve_findings)

        if not all_findings:
            return _empty_result_clean(target)

        # 1. Organizar y priorizar hallazgos (determinista)
        organizer = PlanOrganizer()
        organized = organizer.organize(all_findings)

        # 2. LLM genera el plan con comandos y verificación
        prompt = _build_prompt(
            target       = target,
            organized    = organized,
            recon_output = recon_output,
            context      = context,
        )

        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retornó JSON válido."),
        )

        # Calcular métricas del plan
        action_plan    = result.get("output", {}).get("action_plan", {})
        immediate      = len(action_plan.get("immediate", []))
        short_term     = len(action_plan.get("short_term", []))
        medium_term    = len(action_plan.get("medium_term", []))
        long_term      = len(action_plan.get("long_term", []))
        total_actions  = immediate + short_term + medium_term + long_term

        estimated_hours = (
            immediate   * 0.5 +
            short_term  * 3   +
            medium_term * 8   +
            long_term   * 16
        )

        critical_count = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
        risk_reduction = "alto" if critical_count > 0 else "medio" if len(all_findings) > 3 else "bajo"

        result.setdefault("output", {}).setdefault("metrics", {}).update({
            "total_actions":          total_actions,
            "immediate_count":        immediate,
            "short_term_count":       short_term,
            "estimated_total_hours":  round(estimated_hours, 1),
            "risk_reduction_estimate":risk_reduction,
        })

        result.setdefault("metadata", {}).update({
            "target":               target,
            "total_findings_input": len(all_findings),
            "plan_generated_at":    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        })

        return result


# ═══════════════════════════════════════════════════════════
# ORGANIZADOR DE PLAN (DETERMINISTA)
# ═══════════════════════════════════════════════════════════

class PlanOrganizer:
    """Clasifica y prioriza hallazgos por urgencia sin LLM."""

    def organize(self, findings: list[dict]) -> dict[str, list[OrganizedFinding]]:
        organized: dict[str, list[OrganizedFinding]] = {
            "immediate":   [],
            "short_term":  [],
            "medium_term": [],
            "long_term":   [],
        }

        # Ordenar por severidad primero
        sorted_findings = sorted(
            findings,
            key=lambda f: _SEVERITY_ORDER.index(
                f.get("severity", "INFO").upper()
            ) if f.get("severity", "INFO").upper() in _SEVERITY_ORDER else 99
        )

        priority_counters: dict[str, int] = {k: 1 for k in organized}

        for finding in sorted_findings:
            severity = finding.get("severity", "INFO").upper()
            urgency  = _URGENCY_MAP.get(severity, "long_term")

            of = OrganizedFinding(
                finding  = finding,
                urgency  = urgency,
                priority = priority_counters[urgency],
            )
            organized[urgency].append(of)
            priority_counters[urgency] += 1

        return organized


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _merge_findings(
    findings:      list[dict],
    config_issues: list[dict],
    cve_findings:  list[dict],
) -> list[dict]:
    """Combina y deduplica hallazgos de múltiples fuentes."""
    all_findings: list[dict] = list(findings)

    seen_titles = {f.get("title", "") for f in all_findings}

    for source in (config_issues, cve_findings):
        for f in source:
            title = f.get("title", "")
            if title and title not in seen_titles:
                all_findings.append(f)
                seen_titles.add(title)

    return all_findings


def _build_prompt(
    target:       str,
    organized:    dict[str, list[OrganizedFinding]],
    recon_output: dict,
    context:      str,
) -> str:
    # Construir bloque de hallazgos por categoría
    def format_category(label: str, items: list[OrganizedFinding]) -> str:
        if not items:
            return f"  {label}: ninguno"
        lines = "\n".join(
            f"  {of.priority}. [{of.finding.get('severity','?')}] {of.finding.get('title','')}\n"
            f"     CVE: {of.finding.get('cve') or 'N/A'}\n"
            f"     Remediación base: {of.finding.get('recommendation','')[:120]}"
            for i, of in enumerate(items, 1)
        )
        return f"  {label} ({len(items)} acciones):\n{lines}"

    plan_block = "\n\n".join([
        format_category("INMEDIATO (< 1 hora)", organized["immediate"]),
        format_category("CORTO PLAZO (1-7 días)", organized["short_term"]),
        format_category("MEDIO PLAZO (1-4 semanas)", organized["medium_term"]),
        format_category("LARGO PLAZO (> 1 mes)", organized["long_term"]),
    ])

    # Info del entorno
    os_info  = recon_output.get("os_guess", "desconocido")
    ports    = recon_output.get("open_ports", [])
    services = ", ".join(
        f"{p.get('service','')} {p.get('version','')}".strip()
        for p in ports[:8]
    ) or "no disponible"

    context_block = f"\nContexto adicional:\n{context}" if context else ""

    return f"""
Genera el plan de parches y remediaciones definitivo para el target.

Target  : {target}
OS      : {os_info}
Servicios: {services}

Hallazgos organizados por urgencia:
{plan_block}
{context_block}

Instrucciones:
1. Para cada hallazgo genera una acción concreta en la categoría correcta.
2. command: comando exacto copy-paste ready adaptado al OS ({os_info}).
3. verification: comando para confirmar que el cambio se aplicó.
4. rollback: cómo revertir si algo falla — OBLIGATORIO para servicios críticos (SSH, firewall).
5. Agrupa hallazgos similares en una sola acción cuando sea eficiente.
6. Prioriza dentro de cada categoría: CVEs con exploit primero.
7. executive_summary: máximo 5 oraciones, lenguaje para dirección no técnica.

Genera el JSON siguiendo exactamente el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "action_plan": {
                "immediate": [], "short_term": [],
                "medium_term": [], "long_term": [],
            },
            "metrics":          {},
            "executive_summary":"",
        },
        "metadata": {"error": reason},
    }


def _empty_result_clean(target: str) -> dict:
    """Resultado cuando no hay hallazgos — estado limpio."""
    return {
        "findings": [{
            "title":          "Sin hallazgos de seguridad críticos",
            "severity":       "INFO",
            "description":    f"El análisis de {target} no encontró vulnerabilidades críticas.",
            "evidence":       "Pipeline completo ejecutado sin hallazgos.",
            "recommendation": "Mantener política de actualizaciones y revisar periódicamente.",
            "cve":            None,
        }],
        "output": {
            "action_plan": {"immediate": [], "short_term": [], "medium_term": [], "long_term": []},
            "metrics":     {"total_actions": 0, "risk_reduction_estimate": "bajo"},
            "executive_summary": f"El sistema {target} presenta una postura de seguridad aceptable. "
                                  "Se recomienda mantener las actualizaciones al día y revisar "
                                  "periódicamente con este agente.",
        },
        "metadata": {
            "target":               target,
            "total_findings_input": 0,
            "plan_generated_at":    datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        },
    }
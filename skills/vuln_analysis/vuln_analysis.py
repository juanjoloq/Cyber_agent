"""
skills/vuln_analysis/vuln_analysis.py
VulnAnalysisSkill — análisis de vulnerabilidades sobre los hallazgos de recon.

Correlaciona servicios/versiones detectados con CVEs conocidos.
Depende del output de ReconSkill — necesita open_ports y versiones.
"""

from __future__ import annotations

from pathlib import Path

from services.llm.factory import BaseLLM, get_llm


# ── Carga del SKILL.md ────────────────────────────────────────
_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")


class VulnAnalysisSkill:
    """
    Skill de análisis de vulnerabilidades del agente principal.

    Flujo:
        run(params)
          ├─ 1. Extrae open_ports + versiones del contexto de sesión
          ├─ 2. _build_prompt()   → arma el prompt con los servicios reales
          └─ 3. LLM.generate_json() → CVEs, severidades, cadenas de ataque
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm = llm or get_llm()

    async def run(self, params: dict) -> dict:
        """
        Analiza vulnerabilidades sobre los servicios del target.

        Args:
            params: Dict con:
                - target (str): IP o dominio.
                - open_ports (list): Output de recon.output.open_ports.
                - context (str): Contexto adicional de la sesión.

        Returns:
            Dict con findings (CVEs, misconfigs), cadenas de ataque y metadata.
        """
        target     = params.get("target", "")
        open_ports = params.get("open_ports", [])
        context    = params.get("context", "")

        if not target:
            return _empty_result("No se proporcionó target.")

        prompt = _build_prompt(target, open_ports, context)

        result = self._llm.generate_json(
            prompt,
            system=_SKILL_MD,
            fallback=_empty_result("LLM no retornó JSON válido."),
        )

        # Calcular conteo por severidad si el LLM no lo hizo
        findings = result.get("findings", [])
        if findings:
            by_sev = _count_by_severity(findings)
            result.setdefault("output", {})["vulnerabilities_by_severity"] = by_sev

        result.setdefault("metadata", {}).update({
            "target":                target,
            "services_analyzed":     len(open_ports),
            "tool_used":             "llm_cve_correlation",
        })

        return result


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_prompt(target: str, open_ports: list[dict], context: str) -> str:
    """
    Construye el prompt para el LLM con los servicios detectados.
    Cuanto más concreta sea la versión, más precisa será la correlación CVE.
    """
    if open_ports:
        ports_block = "\n".join(
            f"  - Puerto {p.get('port', '?')}/{p.get('protocol','tcp')} "
            f"→ {p.get('service', 'unknown')} "
            f"{p.get('product','')} {p.get('version','')}".strip()
            for p in open_ports
        )
    else:
        ports_block = "  Sin puertos conocidos — analiza el target de forma general."

    context_block = f"\nContexto adicional de la sesión:\n{context}" if context else ""

    return f"""
Ejecuta el skill de análisis de vulnerabilidades (vuln_analysis).

Target: {target}

Servicios detectados en la fase de recon:
{ports_block}
{context_block}

Instrucciones:
1. Para cada servicio con versión conocida, busca CVEs asociados a esa versión exacta.
2. Prioriza vulnerabilidades explotables remotamente (AV:N en CVSS).
3. Identifica configuraciones inseguras independientemente de CVEs.
4. Si detectas múltiples hallazgos combinables, define una cadena de ataque.
5. Separa hallazgos CONFIRMADOS (versión matchea CVE) de PROBABLES (config insegura).

Genera el JSON de respuesta siguiendo exactamente el formato del SKILL.md.
No inventes CVEs — solo reporta los que aplican a las versiones detectadas.
""".strip()


def _count_by_severity(findings: list[dict]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "vulnerabilities_by_severity": {
                "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0
            },
            "attack_chains":      [],
            "services_analyzed":  [],
        },
        "metadata": {"error": reason},
    }
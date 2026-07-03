"""
agent/router.py
Planner del orquestador — decide qué subagentes y skills activar
basándose en el objetivo y el modo de operación.

El router NO ejecuta nada. Produce un plan estructurado que el
core.py luego ejecuta paso a paso.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from services.llm.factory import BaseLLM, get_llm
from agent.personalities import build_personality


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class OperationMode(str, Enum):
    RECON = "recon"        # Solo reconocimiento pasivo + activo
    FULL = "full"          # Pipeline completo
    EXPLOIT = "exploit"    # Explotación controlada (requiere recon previo)
    REPORT = "report"      # Solo generar reporte de sesión existente
    CODE = "code"          # Análisis de vulnerabilidades en código fuente


@dataclass
class PlanStep:
    """Un paso individual dentro del plan de operación."""
    order: int
    subagent: str
    skill: str
    params: dict[str, Any] = field(default_factory=dict)
    depends_on: list[int] = field(default_factory=list)
    """Índices de pasos que deben completarse antes de este."""
    description: str = ""

    def __repr__(self) -> str:
        return f"Step({self.order}: {self.subagent}.{self.skill})"


@dataclass
class OperationPlan:
    """Plan completo de operación generado por el router."""
    target: str
    mode: OperationMode
    steps: list[PlanStep] = field(default_factory=list)
    reasoning: str = ""

    def steps_for_subagent(self, subagent: str) -> list[PlanStep]:
        return [s for s in self.steps if s.subagent == subagent]

    def __repr__(self) -> str:
        return (
            f"OperationPlan(target={self.target}, "
            f"mode={self.mode}, steps={len(self.steps)})"
        )


# ═══════════════════════════════════════════════════════════
# PLANES PREDETERMINADOS (fallback sin LLM)
# ═══════════════════════════════════════════════════════════

_DEFAULT_PLANS: dict[OperationMode, list[dict]] = {
    OperationMode.RECON: [
        {"order": 1, "subagent": "osint",   "skill": "dns_enum",          "depends_on": []},
        {"order": 2, "subagent": "osint",   "skill": "subdomain_finder",  "depends_on": [1]},
        {"order": 3, "subagent": "pentest", "skill": "port_scan",         "depends_on": [1]},
        {"order": 4, "subagent": "pentest", "skill": "vuln_scan",         "depends_on": [3]},
    ],
    OperationMode.FULL: [
        {"order": 1,  "subagent": "docker_env",    "skill": "sandbox_setup",      "depends_on": []},
        {"order": 2,  "subagent": "osint",          "skill": "dns_enum",           "depends_on": []},
        {"order": 3,  "subagent": "osint",          "skill": "subdomain_finder",   "depends_on": [2]},
        {"order": 4,  "subagent": "osint",          "skill": "metadata_extractor", "depends_on": [2]},
        {"order": 5,  "subagent": "pentest",        "skill": "port_scan",          "depends_on": [2]},
        {"order": 6,  "subagent": "pentest",        "skill": "vuln_scan",          "depends_on": [5]},
        {"order": 7,  "subagent": "hacking_tools",  "skill": "brute_force",        "depends_on": [5]},
        {"order": 8,  "subagent": "hacking_tools",  "skill": "payload_gen",        "depends_on": [6]},
        {"order": 9,  "subagent": "hacking_tools",  "skill": "web_attack",         "depends_on": [8]},
        {"order": 10, "subagent": "forensics",      "skill": "traffic_analysis",   "depends_on": [9]},
        {"order": 11, "subagent": "forensics",      "skill": "log_parser",         "depends_on": [9]},
        {"order": 12, "subagent": "hardening",      "skill": "patch_advisor",      "depends_on": [6]},
        {"order": 13, "subagent": "hardening",      "skill": "cve_lookup",         "depends_on": [6]},
    ],
    OperationMode.EXPLOIT: [
        {"order": 1, "subagent": "docker_env",     "skill": "sandbox_setup",   "depends_on": []},
        {"order": 2, "subagent": "hacking_tools",  "skill": "payload_gen",     "depends_on": [1]},
        {"order": 3, "subagent": "pentest",        "skill": "exploit",         "depends_on": [2]},
        {"order": 4, "subagent": "forensics",      "skill": "log_parser",      "depends_on": [3]},
    ],
    OperationMode.REPORT: [
        {"order": 1, "subagent": "hardening", "skill": "patch_advisor", "depends_on": []},
    ],
    OperationMode.CODE: [
        {"order": 1, "subagent": "code_analysis", "skill": "code_scan",     "depends_on": []},
        {"order": 2, "subagent": "hardening",      "skill": "patch_advisor", "depends_on": [1]},
    ],
}


# ═══════════════════════════════════════════════════════════
# ROUTER
# ═══════════════════════════════════════════════════════════

class AgentRouter:
    """
    Planificador del orquestador.
    Dada un objetivo y un modo, produce un OperationPlan.

    Por defecto usa un plan estático basado en el modo.
    Si use_llm=True, consulta al LLM para un plan adaptado al target.
    """

    def __init__(
        self,
        llm: BaseLLM | None = None,
        use_llm: bool = True,
    ) -> None:
        self._llm = llm or get_llm()
        self._use_llm = use_llm
        self._system = build_personality("orchestrator")

    # Modos que SIEMPRE usan plan estático — el LLM no debe interferir
    _STATIC_ONLY_MODES = frozenset({
        OperationMode.CODE,    # El LLM inventaría un pentest en lugar de code_scan
        OperationMode.REPORT,  # Solo un paso, no necesita LLM
    })

    def plan(
        self,
        target: str,
        mode: OperationMode = OperationMode.FULL,
        context: str = "",
    ) -> OperationPlan:
        """
        Genera un plan de operación para el target dado.

        Args:
            target:  IP, dominio o rango CIDR objetivo.
            mode:    Modo de operación.
            context: Contexto adicional (hallazgos previos, notas del operador).

        Returns:
            OperationPlan con los pasos a ejecutar.
        """
        # Modos con plan fijo — nunca consultar al LLM
        if mode in self._STATIC_ONLY_MODES:
            return self._plan_static(target, mode)

        if self._use_llm:
            return self._plan_with_llm(target, mode, context)
        return self._plan_static(target, mode)

    # ── Plan estático ─────────────────────────────────────────

    def _plan_static(self, target: str, mode: OperationMode) -> OperationPlan:
        """Usa el plan predeterminado para el modo dado."""
        raw_steps = _DEFAULT_PLANS.get(mode, _DEFAULT_PLANS[OperationMode.FULL])
        steps = [
            PlanStep(
                order=s["order"],
                subagent=s["subagent"],
                skill=s["skill"],
                depends_on=s.get("depends_on", []),
                params={"target": target},
            )
            for s in raw_steps
        ]
        return OperationPlan(
            target=target,
            mode=mode,
            steps=steps,
            reasoning="Plan estático basado en modo de operación.",
        )

    # ── Plan con LLM ──────────────────────────────────────────

    def _plan_with_llm(
        self,
        target: str,
        mode: OperationMode,
        context: str,
    ) -> OperationPlan:
        """
        Consulta al LLM para generar un plan adaptado al target.
        Si el LLM falla, hace fallback al plan estático.
        """
        prompt = _build_planning_prompt(target, mode, context)

        raw = self._llm.generate_json(
            prompt,
            system=self._system,
            fallback=None,
        )

        if not raw or "error" in raw:
            return self._plan_static(target, mode)

        try:
            steps = [
                PlanStep(
                    order=s["order"],
                    subagent=s["subagent"],
                    skill=s["skill"],
                    depends_on=s.get("depends_on", []),
                    params={**s.get("params", {}), "target": target},
                    description=s.get("description", ""),
                )
                for s in raw.get("steps", [])
            ]
            return OperationPlan(
                target=target,
                mode=mode,
                steps=steps,
                reasoning=raw.get("reasoning", ""),
            )
        except (KeyError, TypeError):
            return self._plan_static(target, mode)


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_planning_prompt(
    target: str,
    mode: OperationMode,
    context: str,
) -> str:
    available_subagents = {
        "osint":         ["dns_enum", "subdomain_finder", "metadata_extractor"],
        "pentest":       ["port_scan", "vuln_scan", "exploit"],
        "hacking_tools": ["web_attack", "brute_force", "payload_gen"],
        "docker_env":    ["sandbox_setup", "network_isolation", "lab_manager"],
        "forensics":     ["traffic_analysis", "log_parser", "artifact_extractor"],
        "hardening":     ["patch_advisor", "config_hardener", "cve_lookup"],
    }

    context_block = f"\nContexto adicional:\n{context}" if context else ""

    return f"""
Genera un plan de operación de ciberseguridad para el siguiente target.

Target: {target}
Modo: {mode.value}
{context_block}

Subagentes y skills disponibles:
{available_subagents}

Responde con este JSON exacto:
{{
  "reasoning": "explicación breve de por qué este plan",
  "steps": [
    {{
      "order": 1,
      "subagent": "nombre_subagente",
      "skill": "nombre_skill",
      "depends_on": [],
      "params": {{}},
      "description": "qué hace este paso"
    }}
  ]
}}

Reglas:
- Incluye SOLO los pasos necesarios para el modo {mode.value}.
- Respeta las dependencias: recon pasivo antes que activo, sandbox antes que exploit.
- No incluyas pasos redundantes.
- El campo depends_on contiene los order de los pasos previos requeridos.
""".strip()
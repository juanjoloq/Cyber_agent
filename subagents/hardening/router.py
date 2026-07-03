"""
subagents/hardening/router.py
HardeningRouter — decide qué skills activar y en qué orden.

Siempre usa planes estáticos — sin LLM en la planificación.
El orden es fijo y las dependencias son estrictas:
  config_hardener y cve_lookup en paralelo → patch_advisor al final.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class HardeningMode(str, Enum):
    FULL    = "full"    # config_hardener + cve_lookup + patch_advisor
    CVE     = "cve"     # Solo correlación CVE
    CONFIG  = "config"  # Solo análisis de configuración
    REPORT  = "report"  # Solo patch_advisor con hallazgos existentes


@dataclass
class HardeningStep:
    order:       int
    skill:       str
    params:      dict[str, Any] = field(default_factory=dict)
    depends_on:  list[int]      = field(default_factory=list)
    description: str            = ""

    def __repr__(self) -> str:
        return f"HardeningStep({self.order}: {self.skill})"


@dataclass
class HardeningPlan:
    target: str
    mode:   HardeningMode
    steps:  list[HardeningStep] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"HardeningPlan(target={self.target}, mode={self.mode}, steps={len(self.steps)})"


_PLANS: dict[HardeningMode, list[dict]] = {
    HardeningMode.FULL: [
        {
            "order": 1, "skill": "config_hardener",
            "depends_on": [],
            "description": "Analiza configuraciones de servicios e identifica desviaciones",
        },
        {
            "order": 2, "skill": "cve_lookup",
            "depends_on": [],
            "description": "Correlaciona versiones de software con CVEs conocidos",
        },
        {
            "order": 3, "skill": "patch_advisor",
            "depends_on": [1, 2],
            "description": "Genera plan de parches priorizado con todos los hallazgos",
        },
    ],
    HardeningMode.CVE: [
        {
            "order": 1, "skill": "cve_lookup",
            "depends_on": [],
            "description": "Correlación CVE sobre versiones detectadas",
        },
        {
            "order": 2, "skill": "patch_advisor",
            "depends_on": [1],
            "description": "Plan de parches basado en CVEs encontrados",
        },
    ],
    HardeningMode.CONFIG: [
        {
            "order": 1, "skill": "config_hardener",
            "depends_on": [],
            "description": "Análisis de configuraciones de seguridad",
        },
        {
            "order": 2, "skill": "patch_advisor",
            "depends_on": [1],
            "description": "Plan de remediación de configuraciones inseguras",
        },
    ],
    HardeningMode.REPORT: [
        {
            "order": 1, "skill": "patch_advisor",
            "depends_on": [],
            "description": "Genera reporte de parches desde hallazgos existentes",
        },
    ],
}


class HardeningRouter:
    """
    Planner del subagente hardening.
    Planes estáticos — sin LLM.
    """

    def plan(
        self,
        target:  str,
        mode:    HardeningMode = HardeningMode.FULL,
        context: dict | None   = None,
    ) -> HardeningPlan:
        context    = context or {}
        raw_steps  = _PLANS.get(mode, _PLANS[HardeningMode.FULL])

        steps = [
            HardeningStep(
                order       = s["order"],
                skill       = s["skill"],
                depends_on  = s.get("depends_on", []),
                description = s.get("description", ""),
                params      = self._build_params(s["skill"], target, context),
            )
            for s in raw_steps
        ]

        return HardeningPlan(target=target, mode=mode, steps=steps)

    def _build_params(self, skill: str, target: str, context: dict) -> dict:
        base = {"target": target}

        if skill in ("config_hardener", "cve_lookup"):
            base.update({
                "open_ports": context.get("open_ports", []),
                "os_guess":   context.get("os_guess", ""),
                "findings":   context.get("findings", []),
            })
        elif skill == "patch_advisor":
            base.update({
                "findings":      context.get("findings", []),
                "recon_output":  context.get("recon_output", {}),
                "config_issues": context.get("config_issues", []),
                "cve_findings":  context.get("cve_findings", []),
            })

        return base
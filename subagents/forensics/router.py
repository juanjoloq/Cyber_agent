"""
subagents/forensics/router.py
ForensicsRouter — decide que skills activar y en que orden.

Planes estaticos sin LLM.
Dependencias: traffic_analysis y log_parser en paralelo -> artifact_extractor al final.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ForensicsMode(str, Enum):
    FULL     = "full"      # traffic + logs + artefactos
    TRAFFIC  = "traffic"   # Solo analisis de trafico
    LOGS     = "logs"      # Solo analisis de logs
    ARTIFACTS= "artifacts" # Solo extraccion de artefactos


@dataclass
class ForensicsStep:
    order:       int
    skill:       str
    params:      dict[str, Any] = field(default_factory=dict)
    depends_on:  list[int]      = field(default_factory=list)
    description: str            = ""

    def __repr__(self) -> str:
        return f"ForensicsStep({self.order}: {self.skill})"


@dataclass
class ForensicsPlan:
    target: str
    mode:   ForensicsMode
    steps:  list[ForensicsStep] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"ForensicsPlan(target={self.target}, mode={self.mode}, steps={len(self.steps)})"


_PLANS: dict[ForensicsMode, list[dict]] = {
    ForensicsMode.FULL: [
        {
            "order": 1, "skill": "traffic_analysis",
            "depends_on": [],
            "description": "Analisis de trafico de red — protocolos inseguros y patrones de ataque",
        },
        {
            "order": 2, "skill": "log_parser",
            "depends_on": [],
            "description": "Analisis de logs del sistema — IoCs y timeline de eventos",
        },
        {
            "order": 3, "skill": "artifact_extractor",
            "depends_on": [1, 2],
            "description": "Extraccion de artefactos forenses — persistencia y archivos sospechosos",
        },
    ],
    ForensicsMode.TRAFFIC: [
        {
            "order": 1, "skill": "traffic_analysis",
            "depends_on": [],
            "description": "Analisis de trafico de red",
        },
    ],
    ForensicsMode.LOGS: [
        {
            "order": 1, "skill": "log_parser",
            "depends_on": [],
            "description": "Analisis de logs del sistema",
        },
    ],
    ForensicsMode.ARTIFACTS: [
        {
            "order": 1, "skill": "artifact_extractor",
            "depends_on": [],
            "description": "Extraccion de artefactos forenses",
        },
    ],
}


class ForensicsRouter:
    """Planner del subagente forensics. Planes estaticos sin LLM."""

    def plan(
        self,
        target:  str,
        mode:    ForensicsMode = ForensicsMode.FULL,
        context: dict | None   = None,
    ) -> ForensicsPlan:
        context   = context or {}
        raw_steps = _PLANS.get(mode, _PLANS[ForensicsMode.FULL])

        steps = [
            ForensicsStep(
                order       = s["order"],
                skill       = s["skill"],
                depends_on  = s.get("depends_on", []),
                description = s.get("description", ""),
                params      = self._build_params(s["skill"], target, context),
            )
            for s in raw_steps
        ]
        return ForensicsPlan(target=target, mode=mode, steps=steps)

    def _build_params(self, skill: str, target: str, context: dict) -> dict[str, Any]:
        base: dict[str, Any] = {"target": target}

        container_name = context.get("container_name", "cyberagent_target")
        container_id   = context.get("attacker_id", "")
        findings       = context.get("findings", [])

        if skill == "traffic_analysis":
            base["container_id"]   = container_id
            base["container_name"] = container_name
            base["findings"]       = findings

        elif skill == "log_parser":
            base["container_name"] = container_name
            base["findings"]       = findings

        elif skill == "artifact_extractor":
            base["container_name"] = container_name
            base["findings"]       = findings

        return base
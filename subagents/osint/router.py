"""
subagents/osint/router.py
OSINTRouter -- decide que skills activar y en que orden.

Planes estaticos sin LLM.
dns_enum y subdomain_finder en paralelo (orden 1) -> metadata_extractor al final.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class OSINTMode(str, Enum):
    FULL     = "full"      # dns + subdominios + metadatos
    DNS      = "dns"       # Solo enumeracion DNS
    SUBDOMAINS = "subdomains" # Solo subdominios
    METADATA = "metadata"  # Solo metadatos y OSINT humano


@dataclass
class OSINTStep:
    order:       int
    skill:       str
    params:      dict[str, Any] = field(default_factory=dict)
    depends_on:  list[int]      = field(default_factory=list)
    description: str            = ""

    def __repr__(self) -> str:
        return f"OSINTStep({self.order}: {self.skill})"


@dataclass
class OSINTPlan:
    target: str
    mode:   OSINTMode
    steps:  list[OSINTStep] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"OSINTPlan(target={self.target}, mode={self.mode}, steps={len(self.steps)})"


_PLANS: dict[OSINTMode, list[dict]] = {
    OSINTMode.FULL: [
        {
            "order": 1, "skill": "dns_enum",
            "depends_on": [],
            "description": "Enumeracion de registros DNS y configuraciones de seguridad",
        },
        {
            "order": 2, "skill": "subdomain_finder",
            "depends_on": [],
            "description": "Descubrimiento de subdominios activos via crt.sh y subfinder",
        },
        {
            "order": 3, "skill": "metadata_extractor",
            "depends_on": [1, 2],
            "description": "Extraccion de emails, tecnologias y metadatos OSINT",
        },
    ],
    OSINTMode.DNS: [
        {
            "order": 1, "skill": "dns_enum",
            "depends_on": [],
            "description": "Enumeracion DNS completa",
        },
    ],
    OSINTMode.SUBDOMAINS: [
        {
            "order": 1, "skill": "subdomain_finder",
            "depends_on": [],
            "description": "Descubrimiento de subdominios",
        },
    ],
    OSINTMode.METADATA: [
        {
            "order": 1, "skill": "metadata_extractor",
            "depends_on": [],
            "description": "Extraccion de metadatos y datos OSINT",
        },
    ],
}


class OSINTRouter:
    """Planner del subagente osint. Planes estaticos sin LLM."""

    def plan(
        self,
        target:  str,
        mode:    OSINTMode = OSINTMode.FULL,
        context: dict | None = None,
    ) -> OSINTPlan:
        context   = context or {}
        raw_steps = _PLANS.get(mode, _PLANS[OSINTMode.FULL])

        steps = [
            OSINTStep(
                order       = s["order"],
                skill       = s["skill"],
                depends_on  = s.get("depends_on", []),
                description = s.get("description", ""),
                params      = self._build_params(s["skill"], target, context),
            )
            for s in raw_steps
        ]
        return OSINTPlan(target=target, mode=mode, steps=steps)

    def _build_params(
        self,
        skill:   str,
        target:  str,
        context: dict,
    ) -> dict[str, Any]:
        base: dict[str, Any] = {"target": target}
        # Todos los skills de osint solo necesitan el target y contexto
        # Los enriquecimientos adicionales se hacen en el dispatcher
        return base
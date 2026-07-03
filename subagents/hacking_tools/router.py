"""
subagents/hacking_tools/router.py
HackingToolsRouter — decide qué skills activar y en qué orden.

Diferencias respecto al router del agente principal:
  - Scope más estrecho: solo skills ofensivos del subagente.
  - Dependencias más estrictas: payload_gen siempre antes de web_attack.
  - Sin LLM para planificación — usa planes estáticos deterministas.
    (El LLM se usa dentro de cada skill, no en la planificación.)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class HackingMode(str, Enum):
    WEB      = "web"       # Solo análisis web (headers + payloads + ataque)
    BRUTE    = "brute"     # Solo fuerza bruta de credenciales
    FULL     = "full"      # Pipeline completo: brute + payload_gen + web_attack
    PAYLOAD  = "payload"   # Solo generación de payloads (para uso externo)


@dataclass
class HackingStep:
    order:      int
    skill:      str
    params:     dict[str, Any] = field(default_factory=dict)
    depends_on: list[int]      = field(default_factory=list)
    description:str            = ""

    def __repr__(self) -> str:
        return f"HackingStep({self.order}: {self.skill})"


@dataclass
class HackingPlan:
    target: str
    mode:   HackingMode
    steps:  list[HackingStep] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"HackingPlan(target={self.target}, mode={self.mode}, steps={len(self.steps)})"


# ═══════════════════════════════════════════════════════════
# PLANES ESTÁTICOS
# ═══════════════════════════════════════════════════════════

_PLANS: dict[HackingMode, list[dict]] = {
    HackingMode.WEB: [
        {
            "order": 1, "skill": "payload_gen",
            "depends_on": [],
            "description": "Genera payloads adaptados al stack tecnológico",
        },
        {
            "order": 2, "skill": "web_attack",
            "depends_on": [1],
            "description": "Análisis de headers, cookies y prueba de payloads",
        },
    ],
    HackingMode.BRUTE: [
        {
            "order": 1, "skill": "brute_force",
            "depends_on": [],
            "description": "Fuerza bruta sobre servicios de autenticación detectados",
        },
    ],
    HackingMode.FULL: [
        {
            "order": 1, "skill": "brute_force",
            "depends_on": [],
            "description": "Verificación de credenciales débiles en servicios expuestos",
        },
        {
            "order": 2, "skill": "payload_gen",
            "depends_on": [],
            "description": "Generación de payloads para vectores web",
        },
        {
            "order": 3, "skill": "web_attack",
            "depends_on": [2],
            "description": "Análisis web completo con payloads generados",
        },
    ],
    HackingMode.PAYLOAD: [
        {
            "order": 1, "skill": "payload_gen",
            "depends_on": [],
            "description": "Solo generación de payloads para uso externo",
        },
    ],
}


# ═══════════════════════════════════════════════════════════
# ROUTER
# ═══════════════════════════════════════════════════════════

class HackingToolsRouter:
    """
    Planner del subagente hacking_tools.
    Usa planes estáticos — sin LLM en la planificación.

    Uso:
        router = HackingToolsRouter()
        plan = router.plan(target="172.20.0.3", mode=HackingMode.FULL, context={})
    """

    def plan(
        self,
        target:  str,
        mode:    HackingMode = HackingMode.FULL,
        context: dict | None = None,
    ) -> HackingPlan:
        """
        Genera el plan de ataque para el target.

        Args:
            target:  IP, dominio o URL del target.
            mode:    Modo de operación del subagente.
            context: Contexto de la sesión (puertos, tecnologías, hallazgos previos).
                     Usado para enriquecer los params de cada paso.

        Returns:
            HackingPlan con los pasos a ejecutar.
        """
        context = context or {}
        raw_steps = _PLANS.get(mode, _PLANS[HackingMode.FULL])

        steps = [
            HackingStep(
                order       = s["order"],
                skill       = s["skill"],
                depends_on  = s.get("depends_on", []),
                description = s.get("description", ""),
                params      = self._build_params(s["skill"], target, context),
            )
            for s in raw_steps
        ]

        return HackingPlan(target=target, mode=mode, steps=steps)

    def _build_params(
        self,
        skill:   str,
        target:  str,
        context: dict,
    ) -> dict:
        """
        Construye los params iniciales de cada skill
        inyectando información del contexto de sesión.
        """
        base: dict[str, Any] = {"target": target}

        if skill == "brute_force":
            # Detectar servicios de autenticación desde los puertos abiertos
            open_ports   = context.get("open_ports", [])
            auth_services= _detect_auth_services(open_ports)
            base.update({
                "services": auth_services or [{"service": "ssh", "port": 22}],
            })

        elif skill == "payload_gen":
            base.update({
                "vuln_types":   context.get("vuln_types", ["xss", "sqli"]),
                "technologies": context.get("technologies", {}),
                "findings":     context.get("findings", []),
            })

        elif skill == "web_attack":
            open_ports = context.get("open_ports", [])
            base.update({
                "base_url":   context.get("base_url", f"http://{target}"),
                "open_ports": open_ports,
                # payloads se inyectan desde el output de payload_gen en el core
            })

        return base


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _detect_auth_services(open_ports: list[dict]) -> list[dict]:
    """
    Detecta servicios de autenticación desde los puertos abiertos de recon.
    Retorna lista de {service, port} para el brute_force skill.
    """
    auth_ports: dict[int, str] = {
        21: "ftp", 22: "ssh", 23: "telnet",
        80: "http", 443: "https", 3306: "mysql",
        5432: "postgresql", 6379: "redis",
        445: "smb", 3389: "rdp",
    }
    services: list[dict] = []
    for port_info in open_ports:
        port = port_info.get("port", 0)
        if port in auth_ports:
            services.append({"service": auth_ports[port], "port": port})
    return services
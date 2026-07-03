"""
subagents/docker_env/router.py
DockerEnvRouter — decide qué skills activar y en qué orden.

Siempre usa planes estáticos — sin LLM en la planificación.
El orden es fijo y las dependencias son estrictas:
  sandbox_setup → network_isolation → (lab_manager para ops o cleanup)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class DockerEnvMode(str, Enum):
    SETUP    = "setup"    # sandbox_setup + network_isolation
    FULL     = "full"     # setup + verificación + status del lab
    EXEC     = "exec"     # Ejecutar comando en attacker (lab_manager exec)
    CLEANUP  = "cleanup"  # Destruir todos los recursos de la sesión
    STATUS   = "status"   # Solo verificar estado actual del lab


@dataclass
class DockerEnvStep:
    order:       int
    skill:       str
    params:      dict[str, Any] = field(default_factory=dict)
    depends_on:  list[int]      = field(default_factory=list)
    description: str            = ""

    def __repr__(self) -> str:
        return f"DockerEnvStep({self.order}: {self.skill})"


@dataclass
class DockerEnvPlan:
    session_id: str
    mode:       DockerEnvMode
    steps:      list[DockerEnvStep] = field(default_factory=list)

    def __repr__(self) -> str:
        return f"DockerEnvPlan(session={self.session_id}, mode={self.mode}, steps={len(self.steps)})"


_PLANS: dict[DockerEnvMode, list[dict]] = {
    DockerEnvMode.SETUP: [
        {
            "order": 1, "skill": "sandbox_setup",
            "depends_on": [],
            "description": "Crea red interna y levanta contenedor attacker",
        },
        {
            "order": 2, "skill": "network_isolation",
            "depends_on": [1],
            "description": "Verifica que la red está correctamente aislada",
        },
    ],
    DockerEnvMode.FULL: [
        {
            "order": 1, "skill": "sandbox_setup",
            "depends_on": [],
            "description": "Crea red interna, attacker y target vulnerable",
        },
        {
            "order": 2, "skill": "network_isolation",
            "depends_on": [1],
            "description": "Verifica aislamiento de red",
        },
        {
            "order": 3, "skill": "lab_manager",
            "depends_on": [2],
            "description": "Reporta estado completo del laboratorio",
        },
    ],
    DockerEnvMode.EXEC: [
        {
            "order": 1, "skill": "lab_manager",
            "depends_on": [],
            "description": "Ejecuta comando en el contenedor attacker",
        },
    ],
    DockerEnvMode.CLEANUP: [
        {
            "order": 1, "skill": "lab_manager",
            "depends_on": [],
            "description": "Destruye todos los recursos Docker de la sesión",
        },
    ],
    DockerEnvMode.STATUS: [
        {
            "order": 1, "skill": "lab_manager",
            "depends_on": [],
            "description": "Verifica estado actual de contenedores y redes",
        },
    ],
}


class DockerEnvRouter:
    """
    Planner del subagente docker_env.
    Planes estáticos — sin LLM.
    """

    def plan(
        self,
        session_id: str,
        mode:       DockerEnvMode = DockerEnvMode.SETUP,
        context:    dict | None   = None,
    ) -> DockerEnvPlan:
        context   = context or {}
        raw_steps = _PLANS.get(mode, _PLANS[DockerEnvMode.SETUP])

        steps = [
            DockerEnvStep(
                order       = s["order"],
                skill       = s["skill"],
                depends_on  = s.get("depends_on", []),
                description = s.get("description", ""),
                params      = self._build_params(s["skill"], session_id, mode, context),
            )
            for s in raw_steps
        ]

        return DockerEnvPlan(session_id=session_id, mode=mode, steps=steps)

    def _build_params(
        self,
        skill:      str,
        session_id: str,
        mode:       DockerEnvMode,
        context:    dict,
    ) -> dict[str, Any]:
        # Tipado explícito como dict[str, Any] para aceptar str, bool y otros tipos
        base: dict[str, Any] = {"session_id": session_id}

        if skill == "sandbox_setup":
            base["target"]                = context.get("target", "")
            base["with_target_container"] = (mode == DockerEnvMode.FULL)

        elif skill == "network_isolation":
            base["network_name"] = f"cyberagent_{session_id}"
            base["attacker_id"]  = context.get("attacker_id", "")

        elif skill == "lab_manager":
            action = "status"
            if mode == DockerEnvMode.EXEC:
                action = "exec"
            elif mode == DockerEnvMode.CLEANUP:
                action = "cleanup"

            base["action"]    = action
            base["command"]   = context.get("command", "")
            base["container"] = context.get("container", "")

        return base
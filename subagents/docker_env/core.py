"""
subagents/docker_env/core.py
DockerEnvAgent — orquestador del subagente de entornos Docker.

Pipeline interno:
    run(session_id, context, mode)
      ├─ 1. DockerEnvRouter.plan()
      ├─ 2. sandbox_setup     → red interna + contenedor attacker (+ target opcional)
      ├─ 3. network_isolation → verificación de aislamiento
      ├─ 4. lab_manager       → estado operativo del lab
      └─ 5. _consolidate()    → hallazgos + estado para el orquestador principal

El orquestador principal usa este subagente al inicio de cada sesión
en modo full/exploit para preparar el entorno antes de herramientas ofensivas.
"""

from __future__ import annotations

import time

from subagents.docker_env.router import DockerEnvRouter, DockerEnvMode, DockerEnvStep
from subagents.docker_env.skills.sandbox_setup.sandbox_setup         import SandboxSetupSkill
from subagents.docker_env.skills.network_isolation.network_isolation  import NetworkIsolationSkill
from subagents.docker_env.skills.lab_manager.lab_manager             import LabManagerSkill
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService


class DockerEnvAgent:
    """
    Subagente especializado en gestión de entornos Docker para análisis.

    Uso desde el orquestador principal:
        agent = DockerEnvAgent(llm=llm, memory=memory)
        result = await agent.run(
            session_id = "abc123",
            context    = {"target": "172.20.0.3"},
            mode       = "full",
        )

    Uso para ejecutar un comando en el attacker:
        result = await agent.run(
            session_id = "abc123",
            context    = {"command": "nmap -sV 172.20.1.3"},
            mode       = "exec",
        )

    Uso para cleanup al finalizar:
        result = await agent.run(
            session_id = "abc123",
            mode       = "cleanup",
        )
    """

    def __init__(
        self,
        llm:    BaseLLM | None       = None,
        memory: MemoryService | None = None,
    ) -> None:
        self._llm    = llm or get_llm()
        self._memory = memory
        self._router = DockerEnvRouter()

        # Skills — comparten instancia LLM
        self._sandbox_setup      = SandboxSetupSkill(llm=self._llm)
        self._network_isolation  = NetworkIsolationSkill(llm=self._llm)
        self._lab_manager        = LabManagerSkill(llm=self._llm)

        # Estado del sandbox — se actualiza tras sandbox_setup
        # y se pasa a los skills siguientes como contexto
        self._sandbox_state: dict = {}

    async def run(
        self,
        session_id: str,
        context:    dict | None = None,
        mode:       str         = "setup",
    ) -> dict:
        """
        Ejecuta el pipeline del subagente docker_env.

        Args:
            session_id: ID de la sesión activa del agente principal.
            context:    Contexto con target, command, container, etc.
            mode:       "setup" | "full" | "exec" | "cleanup" | "status"

        Returns:
            dict con findings, estado del sandbox y metadata.
        """
        context = context or {}
        start   = time.time()

        try:
            docker_mode = DockerEnvMode(mode)
        except ValueError:
            docker_mode = DockerEnvMode.SETUP

        # Enriquecer contexto con estado del sandbox previo si existe
        enriched_context = {**context, **self._sandbox_state}

        self._log(f"Iniciando docker_env en modo {docker_mode.value} — sesión {session_id}")

        plan = self._router.plan(
            session_id = session_id,
            mode       = docker_mode,
            context    = enriched_context,
        )
        self._log(f"Plan: {len(plan.steps)} pasos")

        results: dict[str, dict] = {}

        for step in sorted(plan.steps, key=lambda s: s.order):
            if not self._deps_ok(step, results):
                self._log(f"[SKIP] {step.skill} — dependencias no satisfechas")
                continue

            self._log(f"[→] {step.skill}")
            result = await self._dispatch(step, results)
            results[step.skill] = result

            # Actualizar estado del sandbox con el output de sandbox_setup
            if step.skill == "sandbox_setup":
                output = result.get("output", {})
                if output.get("sandbox_active"):
                    self._sandbox_state = {
                        "network_name": output.get("network_name", ""),
                        "attacker_ip":  output.get("attacker_ip", ""),
                        "attacker_id":  output.get("attacker_id", ""),
                        "target_ip":    output.get("target_ip", ""),
                        "target_id":    output.get("target_id", ""),
                        "target_services": output.get("target_services", []),
                    }
                    # Enriquecer contexto para network_isolation
                    enriched_context["attacker_id"] = output.get("attacker_id", "")

            if self._memory:
                self._memory.log_step(
                    step    = _StepAdapter(step, session_id),
                    output  = result,
                    success = not bool(result.get("metadata", {}).get("error")),
                )

        # Consolidar hallazgos
        all_findings = [
            finding
            for skill_result in results.values()
            for finding in skill_result.get("findings", [])
        ]

        duration = round(time.time() - start, 2)
        self._log(f"Completado en {duration}s — {len(all_findings)} hallazgos")

        # Extraer estado del sandbox para que el orquestador sepa las IPs
        sandbox_output = results.get("sandbox_setup", {}).get("output", {})

        return {
            "findings": all_findings,
            "output": {
                "skills_executed":   list(results.keys()),
                "sandbox_setup":     sandbox_output,
                "network_isolation": results.get("network_isolation", {}).get("output", {}),
                "lab_manager":       results.get("lab_manager",      {}).get("output", {}),
                # IPs directamente en el output principal para acceso fácil
                "attacker_ip":       sandbox_output.get("attacker_ip", ""),
                "target_ip":         sandbox_output.get("target_ip", ""),
                "network_name":      sandbox_output.get("network_name", ""),
                "sandbox_active":    sandbox_output.get("sandbox_active", False),
                "cleanup_command":   sandbox_output.get("cleanup_command", ""),
            },
            "metadata": {
                "session_id":       session_id,
                "mode":             docker_mode.value,
                "duration_seconds": duration,
                "total_findings":   len(all_findings),
            },
        }

    # ── API pública adicional ─────────────────────────────────

    async def exec_in_attacker(self, session_id: str, command: str) -> tuple[str, int]:
        """
        Atajo para ejecutar un comando en el contenedor attacker.

        Returns:
            (output, exit_code)
        """
        result = await self.run(
            session_id = session_id,
            context    = {"command": command},
            mode       = "exec",
        )
        exec_output = result.get("output", {}).get("lab_manager", {})
        return (
            exec_output.get("exec_output", ""),
            exec_output.get("exec_exit_code", 1),
        )

    async def cleanup(self, session_id: str) -> bool:
        """
        Destruye todos los recursos Docker de la sesión.

        Returns:
            True si el cleanup fue exitoso.
        """
        result = await self.run(session_id=session_id, mode="cleanup")
        return result.get("output", {}).get("lab_manager", {}).get("cleanup_done", False)

    def get_sandbox_state(self) -> dict:
        """Retorna el estado actual del sandbox (IPs, network_name, etc.)"""
        return dict(self._sandbox_state)

    # ── Dispatch interno ──────────────────────────────────────

    async def _dispatch(
        self,
        step:    DockerEnvStep,
        results: dict[str, dict],
    ) -> dict:
        """Despacha al skill correcto enriqueciendo params con outputs previos."""
        params = dict(step.params)

        # network_isolation necesita el attacker_id de sandbox_setup
        if step.skill == "network_isolation":
            sb_output = results.get("sandbox_setup", {}).get("output", {})
            params.setdefault("attacker_id", sb_output.get("attacker_id", ""))
            params.setdefault("network_name", sb_output.get("network_name",
                f"cyberagent_{step.params.get('session_id', '')}"))

        # lab_manager en modo full recibe el estado del sandbox
        elif step.skill == "lab_manager" and self._sandbox_state:
            params.setdefault("network_name", self._sandbox_state.get("network_name", ""))

        try:
            if step.skill == "sandbox_setup":
                return await self._sandbox_setup.run(params)
            elif step.skill == "network_isolation":
                return await self._network_isolation.run(params)
            elif step.skill == "lab_manager":
                return await self._lab_manager.run(params)
            else:
                return {"findings": [], "output": {}, "metadata": {"error": f"Skill desconocido: {step.skill}"}}
        except Exception as exc:
            self._log(f"[✗] Error en {step.skill}: {exc}")
            return {"findings": [], "output": {}, "metadata": {"error": str(exc)}}

    @staticmethod
    def _deps_ok(step: DockerEnvStep, results: dict[str, dict]) -> bool:
        return all(
            dep_skill in results
            for dep_order in step.depends_on
            for dep_skill in [_order_to_skill(dep_order, step)]
        ) if step.depends_on else True

    def _log(self, message: str) -> None:
        print(f"[DockerEnv] {message}")


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _order_to_skill(order: int, current_step: DockerEnvStep) -> str:
    """Mapeo simple order → skill para verificar deps (el router garantiza el orden)."""
    _ORDER_SKILL = {1: "sandbox_setup", 2: "network_isolation", 3: "lab_manager"}
    return _ORDER_SKILL.get(order, "")


class _StepAdapter:
    """Adapta DockerEnvStep a la interfaz que espera MemoryService.log_step()."""
    def __init__(self, step: DockerEnvStep, session_id: str) -> None:
        self.order    = step.order
        self.subagent = "docker_env"
        self.skill    = step.skill
        self.params   = {**step.params, "session_id": session_id}
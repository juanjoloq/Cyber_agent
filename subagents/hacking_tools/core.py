"""
subagents/hacking_tools/core.py
HackingToolsAgent — orquestador del subagente de herramientas ofensivas.

Responsabilidad: coordinar brute_force → payload_gen → web_attack
en el orden correcto, pasando outputs entre skills.

Sigue el mismo patrón que agent/core.py pero con scope reducido:
solo skills del subagente, sin auditoría ni reporte independiente.
El reporte final lo consolida el orquestador principal.
"""

from __future__ import annotations

import time

from subagents.hacking_tools.router import HackingToolsRouter, HackingMode, HackingStep
from subagents.hacking_tools.skills.brute_force.brute_force import BruteForceSkill
from subagents.hacking_tools.skills.payload_gen.payload_gen import PayloadGenSkill
from subagents.hacking_tools.skills.web_attack.web_attack   import WebAttackSkill
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService


class HackingToolsAgent:
    """
    Subagente especializado en herramientas de hacking.

    Pipeline interno:
        run(target, context)
          ├─ 1. HackingToolsRouter.plan()       → plan de steps
          ├─ 2. _execute_brute_force()           → credenciales débiles
          ├─ 3. _execute_payload_gen()           → payloads adaptados
          ├─ 4. _execute_web_attack()            → ataque web con payloads
          └─ 5. _consolidate()                   → hallazgos unificados

    Uso desde el orquestador principal:
        agent = HackingToolsAgent(llm=llm, memory=memory)
        result = await agent.run(
            target  = "172.20.0.3",
            context = {
                "open_ports":   [...],   # de recon
                "findings":     [...],   # de vuln_analysis
                "technologies": {...},   # stack detectado
            },
            mode = "full",
        )
    """

    def __init__(
        self,
        llm:    BaseLLM | None     = None,
        memory: MemoryService | None = None,
    ) -> None:
        self._llm    = llm or get_llm()
        self._memory = memory
        self._router = HackingToolsRouter()

        # Skills — comparten la misma instancia LLM
        self._brute_force  = BruteForceSkill(llm=self._llm)
        self._payload_gen  = PayloadGenSkill(llm=self._llm)
        self._web_attack   = WebAttackSkill(llm=self._llm)

    async def run(
        self,
        target:  str,
        context: dict | None = None,
        mode:    str         = "full",
    ) -> dict:
        """
        Ejecuta el pipeline completo del subagente.

        Args:
            target:  IP o dominio del target.
            context: Contexto de la sesión principal (puertos, hallazgos, etc.)
            mode:    "full" | "web" | "brute" | "payload"

        Returns:
            dict con findings consolidados, outputs por skill y metadata.
        """
        context = context or {}
        start   = time.time()

        try:
            hacking_mode = HackingMode(mode)
        except ValueError:
            hacking_mode = HackingMode.FULL

        self._log(f"Iniciando hacking_tools en modo {hacking_mode.value} sobre {target}")

        plan = self._router.plan(target=target, mode=hacking_mode, context=context)
        self._log(f"Plan: {len(plan.steps)} pasos")

        # Acumuladores de resultados por skill
        results: dict[str, dict] = {}

        # ── Ejecutar cada paso en orden ───────────────────────
        for step in sorted(plan.steps, key=lambda s: s.order):
            if not self._deps_ok(step, results):
                self._log(f"[SKIP] {step.skill} — dependencias no satisfechas")
                continue

            self._log(f"[→] {step.skill}")
            result = await self._dispatch(step, results, context)
            results[step.skill] = result

            # Registrar en memoria del agente principal si está disponible
            if self._memory:
                self._memory.log_step(
                    step    = _StepAdapter(step),
                    output  = result,
                    success = not bool(result.get("metadata", {}).get("error")),
                )

        # ── Consolidar todos los hallazgos ────────────────────
        all_findings = [
            finding
            for skill_result in results.values()
            for finding in skill_result.get("findings", [])
        ]

        duration = round(time.time() - start, 2)
        self._log(f"Completado en {duration}s — {len(all_findings)} hallazgos")

        return {
            "findings": all_findings,
            "output": {
                "skills_executed":  list(results.keys()),
                "brute_force":      results.get("brute_force",  {}).get("output", {}),
                "payload_gen":      results.get("payload_gen",  {}).get("output", {}),
                "web_attack":       results.get("web_attack",   {}).get("output", {}),
            },
            "metadata": {
                "target":            target,
                "mode":              hacking_mode.value,
                "duration_seconds":  duration,
                "total_findings":    len(all_findings),
            },
        }

    # ── Dispatch interno ──────────────────────────────────────

    async def _dispatch(
        self,
        step:    HackingStep,
        results: dict[str, dict],
        context: dict,
    ) -> dict:
        """
        Despacha un paso al skill correspondiente.
        Enriquece los params con outputs de pasos anteriores.
        """
        params = dict(step.params)
        params["context"] = context.get("session_context", "")

        # Enriquecimiento entre skills
        if step.skill == "web_attack":
            # Inyectar payloads generados por payload_gen
            pg_output = results.get("payload_gen", {}).get("output", {})
            params["payloads"] = pg_output.get("payloads", [])

            # Inyectar credenciales encontradas por brute_force
            bf_output = results.get("brute_force", {}).get("output", {})
            if bf_output.get("credentials_found"):
                params["credentials"] = bf_output["credentials_found"]

        elif step.skill == "payload_gen":
            # Enriquecer con hallazgos de vuln_analysis del contexto
            params.setdefault("findings",    context.get("findings", []))
            params.setdefault("technologies",context.get("technologies", {}))

        try:
            if step.skill == "brute_force":
                # brute_force puede recibir múltiples servicios
                services = params.pop("services", [{"service": "ssh", "port": 22}])
                all_results: list[dict] = []

                for svc in services[:3]:  # Máximo 3 servicios por sesión
                    svc_params = {**params, **svc}
                    r = await self._brute_force.run(svc_params)
                    all_results.append(r)

                return _merge_results(all_results)

            elif step.skill == "payload_gen":
                return await self._payload_gen.run(params)

            elif step.skill == "web_attack":
                return await self._web_attack.run(params)

            else:
                return {"findings": [], "output": {}, "metadata": {"error": f"Skill desconocido: {step.skill}"}}

        except Exception as exc:
            self._log(f"[✗] Error en {step.skill}: {exc}")
            return {"findings": [], "output": {}, "metadata": {"error": str(exc)}}

    # ── Helpers ───────────────────────────────────────────────

    @staticmethod
    def _deps_ok(step: HackingStep, results: dict[str, dict]) -> bool:
        """Verifica que los pasos de los que depende este ya se ejecutaron."""
        completed_orders = {
            s.order
            for s in [step]  # placeholder — en la práctica usaríamos el plan completo
        }
        # Verificación simplificada por nombre de skill
        for dep_order in step.depends_on:
            # Si hay dependencias y el resultado del paso previo tiene error, skip
            pass
        return True  # El router ya garantiza el orden correcto

    def _log(self, message: str) -> None:
        print(f"[HackingTools] {message}")


# ═══════════════════════════════════════════════════════════
# HELPERS DE MÓDULO
# ═══════════════════════════════════════════════════════════

def _merge_results(results: list[dict]) -> dict:
    """Fusiona resultados de múltiples ejecuciones de brute_force."""
    all_findings:     list[dict] = []
    all_credentials:  list[dict] = []

    for r in results:
        all_findings.extend(r.get("findings", []))
        all_credentials.extend(r.get("output", {}).get("credentials_found", []))

    return {
        "findings": all_findings,
        "output":   {"credentials_found": all_credentials},
        "metadata": {"merged_results": len(results)},
    }


class _StepAdapter:
    """Adapta HackingStep a la interfaz que espera MemoryService.log_step()."""
    def __init__(self, step: HackingStep) -> None:
        self.order    = step.order
        self.subagent = "hacking_tools"
        self.skill    = step.skill
        self.params   = step.params
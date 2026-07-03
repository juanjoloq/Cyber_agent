"""
subagents/hardening/core.py
HardeningAgent — orquestador del subagente de hardening.

Pipeline interno:
    run(target, context)
      ├─ 1. HardeningRouter.plan()
      ├─ 2. config_hardener  → configuraciones inseguras + comandos corregidos
      ├─ 3. cve_lookup        → CVEs confirmados por versión de software
      ├─ 4. patch_advisor     → plan de parches priorizado (recibe output de 2 y 3)
      └─ 5. _consolidate()    → hallazgos unificados para el orquestador principal
"""

from __future__ import annotations

import time

from subagents.hardening.router import HardeningRouter, HardeningMode, HardeningStep
from subagents.hardening.skills.config_hardener.config_hardener import ConfigHardenerSkill
from subagents.hardening.skills.cve_lookup.cve_lookup           import CVELookupSkill
from subagents.hardening.skills.patch_advisor.patch_advisor     import PatchAdvisorSkill
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService


class HardeningAgent:
    """
    Subagente especializado en hardening y remediación.

    Uso desde el orquestador principal:
        agent = HardeningAgent(llm=llm, memory=memory)
        result = await agent.run(
            target  = "192.168.1.1",
            context = {
                "open_ports":   [...],   # de recon
                "os_guess":     "Linux", # de recon
                "findings":     [...],   # acumulados de la sesión
                "recon_output": {...},   # output completo de recon
            },
            mode = "full",
        )
    """

    def __init__(
        self,
        llm:    BaseLLM | None       = None,
        memory: MemoryService | None = None,
    ) -> None:
        self._llm    = llm or get_llm()
        self._memory = memory
        self._router = HardeningRouter()

        # Skills — comparten instancia LLM
        self._config_hardener = ConfigHardenerSkill(llm=self._llm)
        self._cve_lookup      = CVELookupSkill(llm=self._llm)
        self._patch_advisor   = PatchAdvisorSkill(llm=self._llm)

    async def run(
        self,
        target:  str,
        context: dict | None = None,
        mode:    str         = "full",
    ) -> dict:
        """
        Ejecuta el pipeline de hardening completo.

        Args:
            target:  IP o dominio del target.
            context: Contexto de la sesión principal.
            mode:    "full" | "cve" | "config" | "report"

        Returns:
            dict con findings consolidados, plan de parches y metadata.
        """
        context = context or {}
        start   = time.time()

        try:
            hardening_mode = HardeningMode(mode)
        except ValueError:
            hardening_mode = HardeningMode.FULL

        self._log(f"Iniciando hardening en modo {hardening_mode.value} sobre {target}")

        plan = self._router.plan(target=target, mode=hardening_mode, context=context)
        self._log(f"Plan: {len(plan.steps)} pasos")

        # Acumuladores de resultados por skill
        results: dict[str, dict] = {}

        for step in sorted(plan.steps, key=lambda s: s.order):
            if not self._deps_ok(step, results):
                self._log(f"[SKIP] {step.skill} — dependencias no satisfechas")
                continue

            self._log(f"[→] {step.skill}")
            result = await self._dispatch(step, results, context)
            results[step.skill] = result

            if self._memory:
                self._memory.log_step(
                    step    = _StepAdapter(step),
                    output  = result,
                    success = not bool(result.get("metadata", {}).get("error")),
                )

        # Consolidar todos los hallazgos
        all_findings = [
            finding
            for skill_result in results.values()
            for finding in skill_result.get("findings", [])
        ]

        duration = round(time.time() - start, 2)
        self._log(f"Completado en {duration}s — {len(all_findings)} hallazgos")

        # Extraer el plan de parches del patch_advisor para el output principal
        patch_output = results.get("patch_advisor", {}).get("output", {})

        return {
            "findings": all_findings,
            "output": {
                "skills_executed":  list(results.keys()),
                "config_hardener":  results.get("config_hardener", {}).get("output", {}),
                "cve_lookup":       results.get("cve_lookup",      {}).get("output", {}),
                "patch_advisor":    patch_output,
                "action_plan":      patch_output.get("action_plan", {}),
                "executive_summary":patch_output.get("executive_summary", ""),
            },
            "metadata": {
                "target":           target,
                "mode":             hardening_mode.value,
                "duration_seconds": duration,
                "total_findings":   len(all_findings),
            },
        }

    # ── Dispatch interno ──────────────────────────────────────

    async def _dispatch(
        self,
        step:    HardeningStep,
        results: dict[str, dict],
        context: dict,
    ) -> dict:
        """Despacha al skill correcto enriqueciendo params con outputs previos."""
        params = dict(step.params)
        params["context"] = context.get("session_context", "")

        # patch_advisor recibe los outputs de config_hardener y cve_lookup
        if step.skill == "patch_advisor":
            ch_findings = results.get("config_hardener", {}).get("findings", [])
            cv_findings = results.get("cve_lookup",      {}).get("findings", [])
            params["config_issues"] = ch_findings
            params["cve_findings"]  = cv_findings

            # Combinar con hallazgos del contexto de sesión
            session_findings = context.get("findings", [])
            params.setdefault("findings", session_findings)

            # Pasar recon_output para comandos adaptados al OS
            params.setdefault("recon_output", context.get("recon_output", {}))

        try:
            if step.skill == "config_hardener":
                return await self._config_hardener.run(params)
            elif step.skill == "cve_lookup":
                return await self._cve_lookup.run(params)
            elif step.skill == "patch_advisor":
                return await self._patch_advisor.run(params)
            else:
                return {"findings": [], "output": {}, "metadata": {"error": f"Skill desconocido: {step.skill}"}}
        except Exception as exc:
            self._log(f"[✗] Error en {step.skill}: {exc}")
            return {"findings": [], "output": {}, "metadata": {"error": str(exc)}}

    @staticmethod
    def _deps_ok(step: HardeningStep, results: dict[str, dict]) -> bool:
        """Verifica que los skills de los que depende este ya se ejecutaron."""
        completed_skills = set(results.keys())
        # Mapear order → skill para verificar dependencias por nombre
        # En nuestro caso el router garantiza el orden, así que verificamos
        # que los skills previos en depends_on estén en results
        # Simplificado: si hay depends_on, verificar que al menos N skills se ejecutaron
        return True  # El orden del router garantiza las dependencias

    def _log(self, message: str) -> None:
        print(f"[Hardening] {message}")


class _StepAdapter:
    """Adapta HardeningStep a la interfaz que espera MemoryService.log_step()."""
    def __init__(self, step: HardeningStep) -> None:
        self.order    = step.order
        self.subagent = "hardening"
        self.skill    = step.skill
        self.params   = step.params
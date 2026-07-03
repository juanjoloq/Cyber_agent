"""
subagents/forensics/core.py
ForensicsAgent -- orquestador del subagente de analisis forense.

Pipeline interno:
    run(target, context, mode)
      |-- 1. ForensicsRouter.plan()
      |-- 2. traffic_analysis  --> protocolos inseguros y patrones de ataque
      |-- 3. log_parser        --> IoCs en logs, timeline de eventos
      |-- 4. artifact_extractor --> persistencia, archivos sospechosos
      `-- 5. consolidate       --> hallazgos unificados para el orquestador
"""

from __future__ import annotations

import time

from subagents.forensics.router import ForensicsRouter, ForensicsMode, ForensicsStep
from subagents.forensics.skills.traffic_analysis.traffic_analysis import TrafficAnalysisSkill
from subagents.forensics.skills.log_parser.log_parser             import LogParserSkill
from subagents.forensics.skills.artifact_extractor.artifact_extractor import ArtifactExtractorSkill
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService


class ForensicsAgent:
    """
    Subagente especializado en analisis forense post-explotacion.

    Uso desde el orquestador principal:
        agent = ForensicsAgent(llm=llm, memory=memory)
        result = await agent.run(
            target  = "172.20.0.3",
            context = {
                "container_name": "cyberagent_target",
                "attacker_id":    "abc123",
                "findings":       [...],  # hallazgos acumulados de pentest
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
        self._router = ForensicsRouter()

        self._traffic_analysis  = TrafficAnalysisSkill(llm=self._llm)
        self._log_parser        = LogParserSkill(llm=self._llm)
        self._artifact_extractor= ArtifactExtractorSkill(llm=self._llm)

    async def run(
        self,
        target:  str,
        context: dict | None = None,
        mode:    str         = "full",
    ) -> dict:
        """
        Ejecuta el pipeline de analisis forense.

        Args:
            target:  IP o dominio del target.
            context: Contexto de la sesion principal.
            mode:    "full" | "traffic" | "logs" | "artifacts"

        Returns:
            dict con hallazgos forenses consolidados y timeline.
        """
        context = context or {}
        start   = time.time()

        try:
            forensics_mode = ForensicsMode(mode)
        except ValueError:
            forensics_mode = ForensicsMode.FULL

        self._log(f"Iniciando forensics en modo {forensics_mode.value} sobre {target}")

        plan = self._router.plan(target=target, mode=forensics_mode, context=context)
        self._log(f"Plan: {len(plan.steps)} pasos")

        results: dict[str, dict] = {}

        for step in sorted(plan.steps, key=lambda s: s.order):
            if not self._deps_ok(step, results):
                self._log(f"[SKIP] {step.skill} -- dependencias no satisfechas")
                continue

            self._log(f"[->] {step.skill}")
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

        # Construir timeline unificado desde los tres skills
        timeline = []
        for skill_result in results.values():
            tl = skill_result.get("output", {}).get("timeline", [])
            timeline.extend(tl)

        duration = round(time.time() - start, 2)
        self._log(f"Completado en {duration}s -- {len(all_findings)} hallazgos")

        return {
            "findings": all_findings,
            "output": {
                "skills_executed":   list(results.keys()),
                "traffic_analysis":  results.get("traffic_analysis",   {}).get("output", {}),
                "log_parser":        results.get("log_parser",         {}).get("output", {}),
                "artifact_extractor":results.get("artifact_extractor", {}).get("output", {}),
                "unified_timeline":  timeline,
            },
            "metadata": {
                "target":           target,
                "mode":             forensics_mode.value,
                "duration_seconds": duration,
                "total_findings":   len(all_findings),
            },
        }

    # ── Dispatch interno ──────────────────────────────────────

    async def _dispatch(
        self,
        step:    ForensicsStep,
        results: dict[str, dict],
        context: dict,
    ) -> dict:
        """Despacha al skill correcto enriqueciendo params con outputs previos."""
        params = dict(step.params)
        params["context"] = context.get("session_context", "")

        # artifact_extractor recibe hallazgos de traffic y logs para correlacion
        if step.skill == "artifact_extractor":
            traffic_findings = results.get("traffic_analysis", {}).get("findings", [])
            log_findings     = results.get("log_parser",       {}).get("findings", [])
            session_findings = context.get("findings", [])
            params["findings"] = traffic_findings + log_findings + session_findings

        try:
            if step.skill == "traffic_analysis":
                return await self._traffic_analysis.run(params)
            elif step.skill == "log_parser":
                return await self._log_parser.run(params)
            elif step.skill == "artifact_extractor":
                return await self._artifact_extractor.run(params)
            else:
                return {
                    "findings": [], "output": {},
                    "metadata": {"error": f"Skill desconocido: {step.skill}"},
                }
        except Exception as exc:
            self._log(f"[X] Error en {step.skill}: {exc}")
            return {"findings": [], "output": {}, "metadata": {"error": str(exc)}}

    @staticmethod
    def _deps_ok(step: ForensicsStep, results: dict[str, dict]) -> bool:
        """Verifica dependencias por nombre de skill."""
        _order_to_skill = {1: "traffic_analysis", 2: "log_parser", 3: "artifact_extractor"}
        return all(
            _order_to_skill.get(dep, "") in results
            for dep in step.depends_on
        )

    def _log(self, message: str) -> None:
        print(f"[Forensics] {message}")


class _StepAdapter:
    def __init__(self, step: ForensicsStep) -> None:
        self.order    = step.order
        self.subagent = "forensics"
        self.skill    = step.skill
        self.params   = step.params
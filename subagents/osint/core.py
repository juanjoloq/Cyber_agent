"""
subagents/osint/core.py
OSINTAgent -- orquestador del subagente de reconocimiento pasivo.

Pipeline interno:
    run(target, context, mode)
      |-- 1. OSINTRouter.plan()
      |-- 2. dns_enum          --> registros DNS, SPF, DMARC, zone transfer
      |-- 3. subdomain_finder  --> subdominios activos, riesgo por prefijo
      |-- 4. metadata_extractor --> emails, tecnologias, metadatos
      `-- 5. consolidate       --> hallazgos unificados para el orquestador
"""

from __future__ import annotations

import time

from subagents.osint.router import OSINTRouter, OSINTMode, OSINTStep
from subagents.osint.skills.dns_enum.dns_enum                    import DNSEnumSkill
from subagents.osint.skills.subdomain_finder.subdomain_finder     import SubdomainFinderSkill
from subagents.osint.skills.metadata_extractor.metadata_extractor import MetadataExtractorSkill
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService


class OSINTAgent:
    """
    Subagente especializado en reconocimiento pasivo (OSINT).

    Uso desde el orquestador principal:
        agent = OSINTAgent(llm=llm, memory=memory)
        result = await agent.run(
            target  = "example.com",
            context = {},
            mode    = "full",
        )
    """

    def __init__(
        self,
        llm:    BaseLLM | None       = None,
        memory: MemoryService | None = None,
    ) -> None:
        self._llm    = llm or get_llm()
        self._memory = memory
        self._router = OSINTRouter()

        self._dns_enum           = DNSEnumSkill(llm=self._llm)
        self._subdomain_finder   = SubdomainFinderSkill(llm=self._llm)
        self._metadata_extractor = MetadataExtractorSkill(llm=self._llm)

    async def run(
        self,
        target:  str,
        context: dict | None = None,
        mode:    str         = "full",
    ) -> dict:
        """
        Ejecuta el pipeline OSINT sobre el target.

        Args:
            target:  Dominio o IP objetivo.
            context: Contexto de la sesion principal.
            mode:    "full" | "dns" | "subdomains" | "metadata"

        Returns:
            dict con hallazgos OSINT, subdominios, emails y metadata.
        """
        context = context or {}
        start   = time.time()

        try:
            osint_mode = OSINTMode(mode)
        except ValueError:
            osint_mode = OSINTMode.FULL

        self._log(f"Iniciando OSINT en modo {osint_mode.value} sobre {target}")

        plan = self._router.plan(target=target, mode=osint_mode, context=context)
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

        # Extraer datos clave para el orquestador
        dns_output = results.get("dns_enum", {}).get("output", {})
        sub_output = results.get("subdomain_finder", {}).get("output", {})
        meta_output= results.get("metadata_extractor", {}).get("output", {})

        duration = round(time.time() - start, 2)
        self._log(f"Completado en {duration}s -- {len(all_findings)} hallazgos")

        return {
            "findings": all_findings,
            "output": {
                "skills_executed":    list(results.keys()),
                "dns_enum":           dns_output,
                "subdomain_finder":   sub_output,
                "metadata_extractor": meta_output,
                # Datos clave directamente accesibles
                "a_records":          dns_output.get("a_records", []),
                "subdomains_active":  sub_output.get("active_subdomains", []),
                "emails_found":       meta_output.get("emails_found", []),
                "technologies":       meta_output.get("technologies", []),
            },
            "metadata": {
                "target":           target,
                "mode":             osint_mode.value,
                "duration_seconds": duration,
                "total_findings":   len(all_findings),
            },
        }

    # -- Dispatch interno --

    async def _dispatch(
        self,
        step:    OSINTStep,
        results: dict[str, dict],
        context: dict,
    ) -> dict:
        params = dict(step.params)
        params["context"] = context.get("session_context", "")

        # metadata_extractor se enriquece con subdominios de los pasos anteriores
        if step.skill == "metadata_extractor":
            sub_out = results.get("subdomain_finder", {}).get("output", {})
            dns_out = results.get("dns_enum", {}).get("output", {})
            if sub_out:
                params["active_subdomains"] = sub_out.get("active_subdomains", [])
            if dns_out:
                params["a_records"] = dns_out.get("a_records", [])

        try:
            if step.skill == "dns_enum":
                return await self._dns_enum.run(params)
            elif step.skill == "subdomain_finder":
                return await self._subdomain_finder.run(params)
            elif step.skill == "metadata_extractor":
                return await self._metadata_extractor.run(params)
            else:
                return {
                    "findings": [], "output": {},
                    "metadata": {"error": f"Skill desconocido: {step.skill}"},
                }
        except Exception as exc:
            self._log(f"[X] Error en {step.skill}: {exc}")
            return {"findings": [], "output": {}, "metadata": {"error": str(exc)}}

    @staticmethod
    def _deps_ok(step: OSINTStep, results: dict[str, dict]) -> bool:
        _order_to_skill = {1: "dns_enum", 2: "subdomain_finder", 3: "metadata_extractor"}
        # Si la dependencia es orden 1 o 2 pueden ser ambos dns o subdomain
        # Verificar que al menos los skills de esos ordenes hayan corrido
        for dep_order in step.depends_on:
            dep_skill = _order_to_skill.get(dep_order, "")
            if dep_skill and dep_skill not in results:
                # Verificar si alguno de los skills de ese orden ya corrio
                skills_of_order_1 = {"dns_enum", "subdomain_finder"}
                if dep_order == 1 and not any(s in results for s in skills_of_order_1):
                    return False
        return True

    def _log(self, message: str) -> None:
        print(f"[OSINT] {message}")


class _StepAdapter:
    def __init__(self, step: OSINTStep) -> None:
        self.order    = step.order
        self.subagent = "osint"
        self.skill    = step.skill
        self.params   = step.params
"""
agent/core.py
OrchestratorAgent — cerebro del sistema.

Responsabilidad ÚNICA: coordinar el pipeline completo.
  1. Validar target con ScopeGuard.
  2. Generar plan con AgentRouter.
  3. Ejecutar plan con PlanExecutor + StepDispatcher.
  4. Correr pipeline de auditoría (AuditScanner + AuditReporter).
  5. Construir reporte final con ReportBuilder.
  6. Persistir sesión en MemoryService + FileManager.

No contiene lógica de ejecución, dispatch ni tipos de datos.
Eso vive en executor.py, dispatcher.py y models.py.
"""

from __future__ import annotations

import time

from agent.dispatcher import StepDispatcher
from agent.executor import PlanExecutor
from agent.models import SessionResult
from agent.personalities import build_personality
from agent.router import AgentRouter, OperationMode
from agent.scope_guard import ScopeGuard
from audit.scanner import AuditScanner
from audit.reporter import AuditReporter
from config.settings import settings
from services.context import ContextBuilder
from services.llm.factory import BaseLLM, get_llm
from services.memory import MemoryService
from tools.file_manager import FileManager
from tools.report_builder import ReportBuilder, ReportData, ReportMeta


class OrchestratorAgent:
    """
    Agente orquestador principal.

    Pipeline completo:
        run(target)
          ├─ 1. ScopeGuard.validate_target()
          ├─ 2. AgentRouter.plan()
          ├─ 3. PlanExecutor.execute()  →  StepDispatcher.dispatch()
          ├─ 4. AuditScanner.scan()
          ├─ 5. AuditReporter.generate()   (1 llamada LLM — resumen narrativo)
          ├─ 6. ReportBuilder.save()        (determinista — MD + HTML)
          └─ 7. MemoryService.save() + FileManager.write_json()
    """

    def __init__(
        self,
        memory: MemoryService,
        llm_provider: str | None = None,
        mode: str = "full",
        extra_scope: list[str] | None = None,
        dry_run: bool = False,
        code_scan_path: str | None = None,
    ) -> None:
        self._memory         = memory
        self._mode           = OperationMode(mode)
        self._dry_run        = dry_run
        self._code_scan_path = code_scan_path
        self._llm: BaseLLM = get_llm(llm_provider)

        # Personalidades
        self._orchestrator_prompt = build_personality("orchestrator")
        self._reporter_prompt     = build_personality("reporter")

        # Servicios internos
        self._scope   = ScopeGuard(extra_scope=extra_scope or [])
        self._context = ContextBuilder(memory=memory)
        self._router  = AgentRouter(llm=self._llm, use_llm=True)

        # Ejecución
        self._executor = PlanExecutor(
            scope=self._scope,
            memory=self._memory,
            dry_run=self._dry_run,
            log_fn=self._log,
        )
        
        self._dispatcher = StepDispatcher(
            llm=self._llm,
            context_builder=self._context,
            system_prompt=self._orchestrator_prompt,
        )

        # Audit + report tools (se instancian por sesión en run())
        self._file_manager: FileManager | None   = None
        self._report_builder = ReportBuilder()

    # ── Punto de entrada público ──────────────────────────────

    async def run(self, target: str) -> dict:
        """
        Ejecuta el pipeline completo sobre un target.

        Args:
            target: IP, dominio o rango CIDR objetivo.

        Returns:
            dict con summary, findings, report_path y métricas.
        """
        session_start = time.time()

        # Inicializar FileManager para esta sesión
        self._file_manager = FileManager(session_id=self._memory.session_id)

        # ── 1. Validar target ─────────────────────────────────
        self._scope.add_target(target)
        validation = self._scope.validate_target(target)
        if not validation.allowed:
            return _error_result(target, self._mode.value, validation.reason)

        self._log(f"Target validado: {target}")
        self._log(f"Scope: {self._scope.summary()}")
        self._memory.set_target(target)

        # ── 2. Planificar ─────────────────────────────────────
        plan_context = self._context.build_for_planning(target)
        plan = self._router.plan(target, self._mode, plan_context)

        # Inyectar scan_path en los pasos de code_scan si se proporcionó
        if self._code_scan_path:
            for step in plan.steps:
                if step.skill == "code_scan":
                    step.params["scan_path"] = self._code_scan_path
        self._log(f"Plan: {len(plan.steps)} pasos — modo {self._mode.value}")
        self._memory.set_plan(plan)

        # ── 3. Ejecutar plan ──────────────────────────────────
        results = await self._executor.execute(plan, self._dispatcher.dispatch)

        # Consolidar hallazgos de todos los pasos exitosos
        findings = [
            finding
            for r in results
            if r.success and isinstance(r.output, dict)
            for finding in r.output.get("findings", [])
        ]
        self._memory.add_findings(findings)

        # Guardar evidencias crudas de cada paso
        self._save_step_evidence(results)

        # ── 4. Auditoría ──────────────────────────────────────
        self._log("Ejecutando pipeline de auditoría...")
        scanner      = AuditScanner(memory=self._memory)
        audit_report = scanner.scan()

        if audit_report.has_errors:
            self._log(f"[!] Auditoría: {len(audit_report.errors)} error(s) detectado(s)")
            for err in audit_report.errors:
                self._log(f"    {err}")

        # ── 5. Reporte narrativo (LLM) ────────────────────────
        self._log("Generando reporte narrativo...")
        audit_reporter   = AuditReporter(memory=self._memory, llm=self._llm)
        _, narrative      = await audit_reporter.generate(audit_report)
        self._memory.set_summary(narrative)

        # ── 6. Reporte final (determinista) ───────────────────
        duration  = round(time.time() - session_start, 2)
        successful = sum(1 for r in results if r.success)

        report_data = ReportData(
            meta=ReportMeta(
                session_id       = self._memory.session_id,
                target           = target,
                mode             = self._mode.value,
                duration_seconds = duration,
            ),
            executive_summary = narrative,
            findings          = findings,
            audit_alerts      = [
                {"level": a.level.value, "code": a.code, "message": a.message}
                for a in audit_report.alerts
            ],
            coverage_score   = audit_report.coverage_score,
            integrity_score  = audit_report.integrity_score,
            steps_executed   = len(results),
            steps_failed     = len(results) - successful,
        )

        report_paths = self._report_builder.save(
            data=report_data,
            output_dir=settings.reports_dir / self._memory.session_id,
            formats=["md", "html"],
        )
        report_path = str(report_paths.get("md", ""))
        self._log(f"Reporte guardado: {report_path}")

        # ── 7. Persistir sesión ───────────────────────────────
        self._memory.save()
        self._file_manager.write_json("session_result.json", {
            "target":    target,
            "mode":      self._mode.value,
            "findings":  len(findings),
            "duration":  duration,
            "report_md": report_path,
        })

        self._log(
            f"Sesión completada en {duration}s — "
            f"{successful}/{len(results)} pasos exitosos — "
            f"{len(findings)} hallazgos"
        )

        return SessionResult(
            target          = target,
            mode            = self._mode.value,
            steps_executed  = len(results),
            steps_failed    = len(results) - successful,
            findings        = findings,
            summary         = narrative,
            report_path     = report_path,
            duration_seconds= duration,
        ).to_dict()

    # ── Registro de subagentes reales ─────────────────────────

    def register_handler(self, subagent: str, skill: str, handler) -> None:
        """
        Registra un handler concreto para un (subagent, skill).
        Reemplaza el fallback LLM para ese par específico.

        Uso:
            agent.register_handler("pentest", "port_scan", nmap_handler)
        """
        self._dispatcher.register(subagent, skill, handler)

    # ── Guardado de evidencias ────────────────────────────────

    def _save_step_evidence(self, results) -> None:
        """
        Guarda el output crudo de cada paso como archivo de evidencia.
        Permite trazabilidad completa de la sesión.
        """
        if not self._file_manager:
            return

        for r in results:
            if not r.success or not r.output:
                continue
            filename = f"{r.step.order:02d}_{r.step.subagent}_{r.step.skill}.json"
            try:
                self._file_manager.write_json(filename, r.output)
            except Exception:
                pass  # Evidencia no crítica — no interrumpir el pipeline

    # ── Log interno ───────────────────────────────────────────

    def _log(self, message: str) -> None:
        prefix = "[Orchestrator]" if settings.debug else "[→]"
        print(f"{prefix} {message}")


# ═══════════════════════════════════════════════════════════
# HELPERS DE MÓDULO
# ═══════════════════════════════════════════════════════════

def _error_result(target: str, mode: str, reason: str) -> dict:
    """Retorna un resultado de error estandarizado."""
    return SessionResult(
        target         = target,
        mode           = mode,
        steps_executed = 0,
        steps_failed   = 0,
        findings       = [],
        summary        = f"Error: {reason}",
    ).to_dict()
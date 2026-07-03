"""
agent/executor.py
PlanExecutor — ejecuta un OperationPlan paso a paso.

Responsabilidades:
  - Respetar el orden y las dependencias entre pasos.
  - Validar cada acción contra el ScopeGuard antes de ejecutarla.
  - Manejar dry-run transparentemente.
  - Registrar cada resultado en memoria.

No sabe nada de LLM ni de reportes — eso es responsabilidad de core.py.
"""

from __future__ import annotations

import time
from typing import Callable, Awaitable

from agent.models import StepResult
from agent.router import OperationPlan, PlanStep
from agent.scope_guard import ScopeGuard
from services.memory import MemoryService


# Tipo del dispatcher: función async que recibe un PlanStep y retorna dict
DispatchFn = Callable[[PlanStep], Awaitable[dict]]


class PlanExecutor:
    """
    Ejecuta un OperationPlan respetando dependencias entre pasos.

    Uso:
        executor = PlanExecutor(scope=scope_guard, memory=memory, dry_run=False)
        results = await executor.execute(plan, dispatch_fn=dispatcher.dispatch)
    """

    def __init__(
        self,
        scope: ScopeGuard,
        memory: MemoryService,
        dry_run: bool = False,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self._scope = scope
        self._memory = memory
        self._dry_run = dry_run
        self._log = log_fn or _default_log

    async def execute(
        self,
        plan: OperationPlan,
        dispatch_fn: DispatchFn,
    ) -> list[StepResult]:
        """
        Ejecuta todos los pasos del plan en orden, respetando dependencias.

        Un paso se omite si alguna de sus dependencias falló.
        Retorna la lista de StepResult en el orden de ejecución.

        Args:
            plan:        Plan generado por AgentRouter.
            dispatch_fn: Función que ejecuta un paso y retorna su output.
        """
        results: dict[int, StepResult] = {}

        for step in sorted(plan.steps, key=lambda s: s.order):
            if not self._dependencies_met(step, results):
                self._log(
                    f"[SKIP] Paso {step.order} "
                    f"({step.subagent}.{step.skill}) — dependencia fallida."
                )
                continue

            result = await self._run_step(step, dispatch_fn)
            results[step.order] = result

        return list(results.values())

    # ── Ejecución de paso individual ──────────────────────────

    async def _run_step(
        self,
        step: PlanStep,
        dispatch_fn: DispatchFn,
    ) -> StepResult:
        """
        Ejecuta un paso individual:
        1. Valida contra scope.
        2. Si dry_run, retorna resultado simulado.
        3. Llama a dispatch_fn y registra resultado en memoria.
        """
        target = step.params.get("target", "")

        # 1. Validar scope
        validation = self._scope.validate_action(step.skill, target)
        if not validation.allowed:
            self._log(f"[BLOCK] {validation.reason}")
            return StepResult(
                step=step,
                success=False,
                output=None,
                duration_seconds=0.0,
                error=validation.reason,
            )

        self._log(f"[→] {step.subagent}.{step.skill} sobre '{target}'")

        # 2. Dry run
        if self._dry_run:
            self._log(f"[DRY RUN] {step.skill} simulado.")
            return StepResult(
                step=step,
                success=True,
                output={"dry_run": True, "step": repr(step)},
                duration_seconds=0.0,
            )

        # 3. Ejecutar
        start = time.time()
        try:
            output = await dispatch_fn(step)
            duration = round(time.time() - start, 2)

            self._memory.log_step(step, output, success=True)
            self._log(f"[✓] {step.subagent}.{step.skill} — {duration}s")

            return StepResult(
                step=step,
                success=True,
                output=output,
                duration_seconds=duration,
            )

        except Exception as exc:
            duration = round(time.time() - start, 2)
            error_msg = str(exc)

            self._log(f"[✗] {step.subagent}.{step.skill} — {error_msg}")
            self._memory.log_step(step, {}, success=False, error=error_msg)

            return StepResult(
                step=step,
                success=False,
                output=None,
                duration_seconds=duration,
                error=error_msg,
            )

    # ── Helpers ───────────────────────────────────────────────

    @staticmethod
    def _dependencies_met(
        step: PlanStep,
        results: dict[int, StepResult],
    ) -> bool:
        """
        Retorna True si todos los pasos de los que depende este
        se completaron exitosamente.
        """
        return all(
            results.get(dep) is not None and results[dep].success
            for dep in step.depends_on
        )


# ── Helpers privados del módulo ───────────────────────────────

def _default_log(message: str) -> None:
    print(f"[Executor] {message}")
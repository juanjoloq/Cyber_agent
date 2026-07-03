"""
agent/models.py
Tipos de datos del agente principal.
Dataclasses puras — sin lógica, sin imports del proyecto.
Importadas por core.py, executor.py y dispatcher.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from agent.router import PlanStep


@dataclass
class StepResult:
    """Resultado de la ejecución de un paso individual del plan."""

    step: "PlanStep"
    success: bool
    output: Any
    duration_seconds: float
    error: str = ""

    def __repr__(self) -> str:
        status = "✓" if self.success else "✗"
        return (
            f"StepResult({status} "
            f"{self.step.subagent}.{self.step.skill} "
            f"{self.duration_seconds}s)"
        )


@dataclass
class SessionResult:
    """Resultado completo de una sesión de análisis."""

    target: str
    mode: str
    steps_executed: int
    steps_failed: int
    findings: list[dict]
    summary: str
    report_path: str = ""
    duration_seconds: float = 0.0

    @property
    def steps_successful(self) -> int:
        return self.steps_executed - self.steps_failed

    @property
    def has_critical_findings(self) -> bool:
        return any(
            f.get("severity", "").upper() == "CRITICAL"
            for f in self.findings
        )

    def findings_by_severity(self, severity: str) -> list[dict]:
        return [
            f for f in self.findings
            if f.get("severity", "").upper() == severity.upper()
        ]

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "mode": self.mode,
            "steps_executed": self.steps_executed,
            "steps_failed": self.steps_failed,
            "findings": self.findings,
            "summary": self.summary,
            "report_path": self.report_path,
            "duration_seconds": self.duration_seconds,
        }
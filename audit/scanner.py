"""
audit/scanner.py
AuditScanner — pipeline interno de auditoría que corre automáticamente
al final de cada sesión, ANTES de que el reporter genere el reporte final.

Responsabilidades:
  - Detectar acciones que se salieron del scope autorizado.
  - Verificar integridad de los hallazgos (campos requeridos, severidades válidas).
  - Detectar inconsistencias entre el plan y lo realmente ejecutado.
  - Calcular métricas de cobertura de la sesión.
  - Emitir alertas de auditoría si algo está fuera de lo esperado.

Este módulo es DETERMINISTA — cero llamadas al LLM.
Solo analiza datos ya existentes en memoria.

CAMBIOS v2:
  - _is_valid_finding() agregado — misma lógica que reporter.py
  - _count_findings() usa _is_valid_finding() — números consistentes con el reporte
  - _check_findings_integrity() detecta campos vacíos, no solo faltantes
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from services.memory import MemoryService


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class AlertLevel(str, Enum):
    ERROR   = "ERROR"    # Violación grave — debe bloquearse o revisarse
    WARNING = "WARNING"  # Anomalía — puede continuar pero debe registrarse
    INFO    = "INFO"     # Observación — sin impacto en la sesión


@dataclass
class AuditAlert:
    level:   AlertLevel
    code:    str          # Identificador único del tipo de alerta
    message: str
    detail:  str = ""

    def __str__(self) -> str:
        return f"[{self.level.value}] {self.code}: {self.message}"


@dataclass
class AuditReport:
    """Resultado del scanner — consumido por audit/reporter.py."""

    session_id:        str
    target:            str
    alerts:            list[AuditAlert] = field(default_factory=list)
    coverage_score:    float = 0.0   # 0.0 – 1.0
    integrity_score:   float = 0.0   # 0.0 – 1.0
    steps_planned:     int   = 0
    steps_executed:    int   = 0
    steps_failed:      int   = 0
    findings_total:    int   = 0
    findings_invalid:  int   = 0

    @property
    def has_errors(self) -> bool:
        return any(a.level == AlertLevel.ERROR for a in self.alerts)

    @property
    def has_warnings(self) -> bool:
        return any(a.level == AlertLevel.WARNING for a in self.alerts)

    @property
    def errors(self) -> list[AuditAlert]:
        return [a for a in self.alerts if a.level == AlertLevel.ERROR]

    @property
    def warnings(self) -> list[AuditAlert]:
        return [a for a in self.alerts if a.level == AlertLevel.WARNING]

    def summary_line(self) -> str:
        return (
            f"Cobertura {self.coverage_score:.0%} | "
            f"Integridad {self.integrity_score:.0%} | "
            f"{len(self.errors)} errores | "
            f"{len(self.warnings)} advertencias"
        )


# ═══════════════════════════════════════════════════════════
# SCANNER
# ═══════════════════════════════════════════════════════════

class AuditScanner:
    """
    Analiza la sesión completa y produce un AuditReport.

    Uso:
        scanner = AuditScanner(memory=memory)
        report  = scanner.scan()
    """

    def __init__(self, memory: "MemoryService") -> None:
        self._memory = memory
        self._alerts: list[AuditAlert] = []

    def scan(self) -> AuditReport:
        """
        Ejecuta todos los checks de auditoría sobre la sesión actual.

        Returns:
            AuditReport con alertas, scores y métricas.
        """
        self._alerts = []

        action_log = self._memory.get_action_log()
        findings   = self._memory.get_findings()
        target     = self._memory.get_target()
        plan       = self._memory.get_plan()

        # ── Checks ───────────────────────────────────────────
        self._check_target(target)
        self._check_action_log(action_log)
        self._check_findings_integrity(findings)
        self._check_failed_steps(action_log)
        self._check_scope_violations(action_log, target)

        # ── Métricas ─────────────────────────────────────────
        steps_planned  = len(plan.get("steps", [])) if isinstance(plan, dict) else 0
        steps_executed = len(action_log)
        steps_failed   = sum(1 for s in action_log if not s.get("success", True))
        findings_total, findings_invalid = self._count_findings(findings)

        coverage_score  = self._calc_coverage(steps_planned, steps_executed)
        integrity_score = self._calc_integrity(findings_total, findings_invalid)

        return AuditReport(
            session_id       = self._memory.session_id,
            target           = target,
            alerts           = list(self._alerts),
            coverage_score   = coverage_score,
            integrity_score  = integrity_score,
            steps_planned    = steps_planned,
            steps_executed   = steps_executed,
            steps_failed     = steps_failed,
            findings_total   = findings_total,
            findings_invalid = findings_invalid,
        )

    # ── Checks individuales ───────────────────────────────────

    def _check_target(self, target: str) -> None:
        if not target:
            self._add(
                AlertLevel.ERROR,
                "NO_TARGET",
                "La sesión no tiene target registrado.",
            )

    def _check_action_log(self, log: list[dict]) -> None:
        if not log:
            self._add(
                AlertLevel.WARNING,
                "EMPTY_LOG",
                "La sesión no registró ninguna acción ejecutada.",
            )
            return

        # Detectar pasos sin subagente o skill registrado
        for entry in log:
            if not entry.get("subagent") or not entry.get("skill"):
                self._add(
                    AlertLevel.WARNING,
                    "INCOMPLETE_LOG_ENTRY",
                    "Entrada de log con subagente o skill vacío.",
                    detail=str(entry),
                )

    def _check_findings_integrity(self, findings: list[dict]) -> None:
        """
        Detecta findings inválidos por campos faltantes O vacíos.
        Usa _is_valid_finding() para ser consistente con reporter.py.
        """
        for i, f in enumerate(findings):
            if not self._is_valid_finding(f):
                # Identificar exactamente qué campos fallan
                missing = [
                    field_name
                    for field_name in [
                        "title",
                        "severity",
                        "description",
                        "evidence",
                        "recommendation",
                    ]
                    if not str(f.get(field_name, "")).strip()
                ]
                self._add(
                    AlertLevel.WARNING,
                    "FINDING_INVALID",
                    (
                        f"Hallazgo #{i + 1} inválido "
                        f"(campos vacíos o faltantes): {missing}"
                    ),
                    detail=f.get("title", "sin título"),
                )

    def _check_failed_steps(self, log: list[dict]) -> None:
        failed = [e for e in log if not e.get("success", True)]
        if not failed:
            return

        failure_rate = len(failed) / len(log) if log else 0

        if failure_rate >= 0.5:
            self._add(
                AlertLevel.ERROR,
                "HIGH_FAILURE_RATE",
                f"{len(failed)}/{len(log)} pasos fallaron ({failure_rate:.0%}). "
                "Los resultados pueden ser incompletos.",
            )
        elif failed:
            names = [f"{e.get('subagent')}.{e.get('skill')}" for e in failed[:3]]
            self._add(
                AlertLevel.WARNING,
                "STEPS_FAILED",
                f"{len(failed)} paso(s) fallaron: {', '.join(names)}",
            )

    def _check_scope_violations(self, log: list[dict], target: str) -> None:
        """
        Detecta si algún paso en el log tiene un target diferente
        al target autorizado de la sesión.
        """
        if not target:
            return

        for entry in log:
            params = entry.get("params", {})
            step_target = params.get("target", "")
            if step_target and step_target != target:
                self._add(
                    AlertLevel.ERROR,
                    "SCOPE_VIOLATION",
                    f"Acción ejecutada sobre target no autorizado: '{step_target}'",
                    detail=f"{entry.get('subagent')}.{entry.get('skill')}",
                )

    # ── Cálculo de scores ─────────────────────────────────────

    @staticmethod
    def _calc_coverage(planned: int, executed: int) -> float:
        if planned == 0:
            return 1.0 if executed > 0 else 0.0
        return min(executed / planned, 1.0)

    @staticmethod
    def _calc_integrity(total: int, invalid: int) -> float:
        if total == 0:
            return 1.0
        return max(0.0, (total - invalid) / total)

    @staticmethod
    def _count_findings(findings: list[dict]) -> tuple[int, int]:
        """
        Cuenta findings totales e inválidos usando _is_valid_finding(),
        garantizando que los números sean idénticos a los del reporter.
        """
        invalid = sum(
            1
            for f in findings
            if not AuditScanner._is_valid_finding(f)
        )
        return len(findings), invalid

    @staticmethod
    def _is_valid_finding(finding: dict) -> bool:
        """
        Valida un finding con los mismos criterios que reporter.py.
        Un finding es válido si:
          - Es un dict
          - Tiene los 5 campos requeridos presentes y con contenido
          - title no es vacío, "—" ni "sin título"
          - severity es una de las 5 válidas
        """
        _required = {
            "title",
            "severity",
            "description",
            "evidence",
            "recommendation",
        }
        _valid_severities = {
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
            "INFO",
        }

        if not isinstance(finding, dict):
            return False

        # Verificar que todas las claves requeridas existan
        if _required - finding.keys():
            return False

        title = str(finding.get("title", "")).strip()
        if not title or title == "—" or title.lower() == "sin título":
            return False

        if not str(finding.get("description", "")).strip():
            return False

        if not str(finding.get("evidence", "")).strip():
            return False

        if not str(finding.get("recommendation", "")).strip():
            return False

        severity = str(finding.get("severity", "")).upper()
        if severity not in _valid_severities:
            return False

        return True

    # ── Helper ────────────────────────────────────────────────

    def _add(self, level: AlertLevel, code: str, message: str, detail: str = "", ) -> None:
        self._alerts.append(AuditAlert(level=level, code=code, message=message, detail=detail))
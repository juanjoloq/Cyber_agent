"""
services/context.py
ContextBuilder — construye el string de contexto que se inyecta
en cada llamada al LLM para que tenga información relevante de la sesión.

El contexto incluye: target, hallazgos previos relevantes, últimas acciones.
Se mantiene conciso para no desperdiciar tokens.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from services.memory import MemoryService
    from agent.router import PlanStep


# Severidades ordenadas de mayor a menor impacto
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Máximo de hallazgos a incluir en el contexto
_MAX_FINDINGS_IN_CONTEXT = 10

# Máximo de acciones previas a incluir
_MAX_ACTIONS_IN_CONTEXT = 5


class ContextBuilder:
    """
    Construye strings de contexto para enriquecer los prompts del LLM.

    El contexto debe ser:
    - Conciso: no más de lo necesario para cada llamada.
    - Relevante: prioriza los hallazgos más críticos.
    - Actualizado: refleja el estado real de la sesión.
    """

    def __init__(self, memory: MemoryService) -> None:
        self._memory = memory

    def build_for_planning(self, target: str) -> str:
        """
        Contexto para la fase de planificación (router).
        Incluye: target, sesión previa si existe.
        """
        parts: list[str] = [f"Target: {target}"]

        if not self._memory.is_new():
            parts.append(f"Sesión previa: {self._memory.session_id}")
            summary = self._memory.get_summary()
            if summary:
                parts.append(f"Resumen anterior: {summary[:300]}")

        prev_findings = self._memory.get_findings()
        if prev_findings:
            parts.append(
                f"Hallazgos previos: {len(prev_findings)} "
                f"({self._count_by_severity(prev_findings)})"
            )

        return "\n".join(parts)

    def build_for_step(self, step: Any) -> str:
        """
        Contexto para la ejecución de un paso específico.
        Incluye: target, hallazgos relevantes, últimas acciones.
        """
        target = self._memory.get_target()
        parts: list[str] = [f"Target activo: {target}"]

        # Hallazgos más críticos de la sesión
        findings = self._get_top_findings()
        if findings:
            parts.append("Hallazgos relevantes de esta sesión:")
            for f in findings:
                severity = f.get("severity", "INFO")
                title = f.get("title", "Sin título")
                desc = f.get("description", "")[:100]
                parts.append(f"  [{severity}] {title}: {desc}")

        # Últimas acciones ejecutadas (para contexto de estado)
        last_actions = self._memory.get_last_outputs(_MAX_ACTIONS_IN_CONTEXT)
        if last_actions:
            parts.append("Últimas acciones:")
            for action in last_actions:
                status = "✓" if action.get("success") else "✗"
                subagent = action.get("subagent", "")
                skill = action.get("skill", "")
                summary = action.get("output_summary", "")[:80]
                parts.append(f"  {status} {subagent}.{skill}: {summary}")

        return "\n".join(parts)

    def build_for_report(self) -> str:
        """
        Contexto completo para la generación del reporte final.
        Incluye todos los hallazgos y el log completo de acciones.
        """
        target = self._memory.get_target()
        findings = self._memory.get_findings()
        action_log = self._memory.get_action_log()

        parts: list[str] = [
            f"Target: {target}",
            f"Total hallazgos: {len(findings)}",
            f"Pasos ejecutados: {len(action_log)}",
        ]

        # Estadísticas de hallazgos por severidad
        if findings:
            stats = self._count_by_severity(findings)
            parts.append(f"Distribución por severidad: {stats}")

        # Todos los hallazgos ordenados por severidad
        sorted_findings = self._sort_findings_by_severity(findings)
        for f in sorted_findings[:_MAX_FINDINGS_IN_CONTEXT]:
            severity = f.get("severity", "INFO")
            title = f.get("title", "")
            evidence = f.get("evidence", "")[:150]
            rec = f.get("recommendation", "")[:100]
            parts.append(
                f"\n[{severity}] {title}\n"
                f"  Evidencia: {evidence}\n"
                f"  Remediación: {rec}"
            )

        return "\n".join(parts)

    def build_minimal(self) -> str:
        """
        Contexto mínimo: solo target y hallazgos críticos.
        Útil cuando se quiere ahorrar tokens.
        """
        target = self._memory.get_target()
        critical = self._memory.get_findings_by_severity("CRITICAL")
        high = self._memory.get_findings_by_severity("HIGH")

        parts = [f"Target: {target}"]

        if critical:
            titles = [f.get("title", "") for f in critical[:3]]
            parts.append(f"Hallazgos CRÍTICOS: {', '.join(titles)}")

        if high:
            titles = [f.get("title", "") for f in high[:3]]
            parts.append(f"Hallazgos ALTOS: {', '.join(titles)}")

        return "\n".join(parts)

    # ── Helpers privados ──────────────────────────────────────

    def _get_top_findings(self) -> list[dict]:
        """Retorna los hallazgos más críticos, ordenados por severidad."""
        findings = self._memory.get_findings()
        sorted_f = self._sort_findings_by_severity(findings)
        return sorted_f[:_MAX_FINDINGS_IN_CONTEXT]

    @staticmethod
    def _sort_findings_by_severity(findings: list[dict]) -> list[dict]:
        """Ordena hallazgos de mayor a menor severidad."""
        def severity_key(f: dict) -> int:
            sev = f.get("severity", "INFO").upper()
            try:
                return _SEVERITY_ORDER.index(sev)
            except ValueError:
                return len(_SEVERITY_ORDER)

        return sorted(findings, key=severity_key)

    @staticmethod
    def _count_by_severity(findings: list[dict]) -> str:
        """Retorna string con conteo por severidad."""
        counts: dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "INFO").upper()
            counts[sev] = counts.get(sev, 0) + 1

        parts = []
        for sev in _SEVERITY_ORDER:
            if sev in counts:
                parts.append(f"{sev}: {counts[sev]}")

        return ", ".join(parts) if parts else "ninguno"

    # ── Métodos para el dispatcher ────────────────────────────

    def get_skill_output(self, skill_name: str) -> dict | None:
        """
        Retorna el output del último paso exitoso de un skill específico.
        Usado por el dispatcher para pasar datos entre skills (ej: recon → vuln_analysis).

        Args:
            skill_name: Nombre del skill (ej: "recon", "vuln_analysis").

        Returns:
            dict con el output del skill, o None si no hay resultado previo.
        """
        log = self._memory.get_action_log()
        # Recorrer en orden inverso para obtener el más reciente
        for entry in reversed(log):
            if entry.get("skill") == skill_name and entry.get("success"):
                raw_output = entry.get("raw_output")
                if isinstance(raw_output, dict):
                    return raw_output.get("output")
        return None

    def get_skill_findings(self, skill_name: str) -> list[dict]:
        """
        Retorna los hallazgos registrados por un skill específico.
        Usado por exploit_research para obtener los CVEs de vuln_analysis.

        Args:
            skill_name: Nombre del skill.

        Returns:
            Lista de hallazgos del skill, o [] si no hay.
        """
        log = self._memory.get_action_log()
        for entry in reversed(log):
            if entry.get("skill") == skill_name and entry.get("success"):
                raw_output = entry.get("raw_output")
                if isinstance(raw_output, dict):
                    return raw_output.get("findings", [])
        return []

    def get_all_findings(self) -> list[dict]:
        """
        Retorna todos los hallazgos acumulados de la sesión, ordenados por severidad.
        Usado por remediation para tener el panorama completo.
        """
        findings = self._memory.get_findings()
        return self._sort_findings_by_severity(findings)
"""
services/memory.py
MemoryService — historial de sesión, hallazgos y trazabilidad de acciones.
Persiste en JSON por sesión dentro de /memory/.

CAMBIOS v2:
  - add_findings() ya no muta los dicts originales (copia antes de agregar)
  - _summarize_output() es seguro ante outputs no-serializables
  - clear() agregado para reset explícito sin crear instancia nueva
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.settings import settings


class MemoryService:
    """
    Gestiona el estado completo de una sesión de análisis.

    Responsabilidades:
    - Registrar cada acción ejecutada con timestamp y resultado.
    - Acumular hallazgos de todos los subagentes.
    - Persistir el estado en disco (JSON) para retomar sesiones.
    - Proveer el historial al ContextBuilder para enriquecer los prompts.

    Uso:
        memory = MemoryService()                      # nueva sesión
        memory = MemoryService(session_id="abc123")   # retomar sesión
    """

    def __init__(self, session_id: str | None = None) -> None:
        self.session_id: str = session_id or _generate_session_id()
        self._path: Path = settings.memory_dir / f"{self.session_id}.json"
        self._state: dict = self._load()

    # ── Configuración de sesión ───────────────────────────────

    def set_target(self, target: str) -> None:
        self._state["target"] = target
        self._state["started_at"] = _now()

    def set_plan(self, plan: Any) -> None:
        """Guarda el plan de operación (OperationPlan → dict)."""
        self._state["plan"] = _safe_serialize(plan)

    def set_summary(self, summary: str) -> None:
        self._state["summary"] = summary
        self._state["finished_at"] = _now()

    # ── Acciones ──────────────────────────────────────────────

    def log_step(
        self,
        step: Any,
        output: dict,
        success: bool,
        error: str = "",
    ) -> None:
        """
        Registra la ejecución de un paso con su resultado.

        Args:
            step:    PlanStep ejecutado.
            output:  Resultado del subagente.
            success: Si el paso fue exitoso.
            error:   Mensaje de error si success=False.
        """
        entry = {
            "timestamp":      _now(),
            "order":          getattr(step, "order", 0),
            "subagent":       getattr(step, "subagent", ""),
            "skill":          getattr(step, "skill", ""),
            "params":         getattr(step, "params", {}),
            "success":        success,
            "output_summary": _summarize_output(output),
            "raw_output":     output,
            "error":          error,
        }
        self._state.setdefault("action_log", []).append(entry)

    # ── Hallazgos ─────────────────────────────────────────────

    def add_findings(self, findings: list[dict]) -> None:
        """
        Agrega hallazgos al registro de la sesión.

        Copia cada finding antes de agregar recorded_at para no
        mutar los dicts originales que vienen del skill.
        """
        existing = self._state.setdefault("findings", [])
        for f in findings:
            entry = dict(f)              # copia superficial — no muta el original
            entry["recorded_at"] = _now()
            existing.append(entry)

    def get_findings(self) -> list[dict]:
        return self._state.get("findings", [])

    def get_findings_by_severity(self, severity: str) -> list[dict]:
        return [
            f for f in self.get_findings()
            if f.get("severity", "").upper() == severity.upper()
        ]

    # ── Historial ─────────────────────────────────────────────

    def get_action_log(self) -> list[dict]:
        return self._state.get("action_log", [])

    def get_last_outputs(self, n: int = 3) -> list[dict]:
        """Retorna los últimos N outputs para contexto."""
        log = self.get_action_log()
        return log[-n:] if len(log) >= n else log

    def get_target(self) -> str:
        return self._state.get("target", "")

    def get_summary(self) -> str:
        return self._state.get("summary", "")

    def get_plan(self) -> dict:
        """Retorna el plan serializado de la sesión."""
        return self._state.get("plan", {})

    def is_new(self) -> bool:
        """True si la sesión es nueva (no tiene acciones registradas)."""
        return len(self.get_action_log()) == 0

    # ── Reset ─────────────────────────────────────────────────

    def clear(self) -> None:
        """
        Resetea findings y action_log en memoria sin tocar disco
        ni cambiar session_id ni target.

        Útil para evitar contaminación si la misma instancia se
        reutiliza (tests, modo report con retoma de sesión).
        """
        self._state["findings"]   = []
        self._state["action_log"] = []
        self._state["summary"]    = ""
        self._state["plan"]       = {}

    # ── Persistencia ──────────────────────────────────────────

    def save(self) -> Path:
        """Guarda el estado en disco. Retorna la ruta del archivo."""
        settings.memory_dir.mkdir(parents=True, exist_ok=True)
        self._path.write_text(
            json.dumps(self._state, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return self._path

    def _load(self) -> dict:
        """Carga sesión existente o crea un estado vacío."""
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                return data
            except (json.JSONDecodeError, OSError):
                pass

        return {
            "session_id": self.session_id,
            "created_at": _now(),
            "target": "",
            "plan": {},
            "action_log": [],
            "findings": [],
            "summary": "",
        }

    def __repr__(self) -> str:
        findings_count = len(self.get_findings())
        steps_count = len(self.get_action_log())
        return (
            f"MemoryService(session={self.session_id}, "
            f"target={self.get_target()!r}, "
            f"steps={steps_count}, findings={findings_count})"
        )


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _generate_session_id() -> str:
    """Genera un ID de sesión corto y legible."""
    return uuid.uuid4().hex[:8]


def _now() -> str:
    """Timestamp ISO 8601 en UTC."""
    return datetime.now(timezone.utc).isoformat()


def _safe_serialize(obj: Any) -> Any:
    """
    Convierte objetos no-JSON-serializables a dict/str recursivamente.
    Maneja dataclasses, OperationPlan, PlanStep y listas de los mismos.
    """
    if obj is None:
        return None
    if isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, list):
        return [_safe_serialize(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _safe_serialize(v) for k, v in obj.items()}
    if hasattr(obj, "__dict__"):
        return {k: _safe_serialize(v) for k, v in obj.__dict__.items()
                if not k.startswith("_")}
    if hasattr(obj, "_asdict"):
        return _safe_serialize(obj._asdict())
    # Enums y otros — convertir a string
    return str(obj)


def _summarize_output(output: dict) -> str:
    """
    Genera un resumen corto del output para el log.
    Seguro ante outputs que contienen objetos no-serializables.
    """
    if not output:
        return ""
    findings = output.get("findings", [])
    if findings:
        titles = [str(f.get("title", "")) for f in findings[:3]]
        return f"{len(findings)} hallazgo(s): {titles}"
    # Serializar output de forma segura antes de truncar
    try:
        raw = json.dumps(_safe_serialize(output.get("output", "")), ensure_ascii=False)
    except Exception:
        raw = str(output.get("output", ""))
    return raw[:120]
"""
agent/__init__.py
Exporta la interfaz pública del paquete agent.
Importar desde aquí, no desde los módulos internos directamente.

Uso:
    from agent import OrchestratorAgent
    from agent import OperationMode
"""

from agent.core import OrchestratorAgent
from agent.models import SessionResult, StepResult
from agent.router import OperationMode
from agent.scope_guard import ScopeGuard

__all__ = [
    "OrchestratorAgent",
    "SessionResult",
    "StepResult",
    "OperationMode",
    "ScopeGuard",
]
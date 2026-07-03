"""
agent/personalities/__init__.py
Exporta build_personality(role) — punto de entrada único para obtener
el system prompt de cualquier personalidad del agente principal.
"""

from agent.personalities.base import BASE_RULES
from agent.personalities.orchestrator import ORCHESTRATOR_PERSONALITY
from agent.personalities.analyst import ANALYST_PERSONALITY
from agent.personalities.reporter import REPORTER_PERSONALITY


_PERSONALITIES: dict[str, str] = {
    "orchestrator": ORCHESTRATOR_PERSONALITY,
    "analyst": ANALYST_PERSONALITY,
    "reporter": REPORTER_PERSONALITY,
}


def build_personality(role: str) -> str:
    """
    Construye el system prompt completo para un rol dado.
    Combina las reglas base con la personalidad específica del rol.

    Args:
        role: "orchestrator" | "analyst" | "reporter"

    Returns:
        String listo para usar como system prompt del LLM.

    Raises:
        ValueError: si el rol no existe.
    """
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )

    return f"{BASE_RULES}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
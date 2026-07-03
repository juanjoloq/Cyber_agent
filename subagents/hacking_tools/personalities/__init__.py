"""
subagents/hacking_tools/personalities/__init__.py
Exporta build_personality(role) para el subagente hacking_tools.
"""

from subagents.hacking_tools.personalities.base              import HACKING_TOOLS_BASE
from subagents.hacking_tools.personalities.hacker            import HACKER_PERSONALITY
from subagents.hacking_tools.personalities.payload_specialist import PAYLOAD_SPECIALIST_PERSONALITY

_PERSONALITIES: dict[str, str] = {
    "hacker":            HACKER_PERSONALITY,
    "payload_specialist": PAYLOAD_SPECIALIST_PERSONALITY,
}


def build_personality(role: str) -> str:
    """
    Construye el system prompt completo para un rol del subagente.
    Combina las reglas base con la personalidad específica.

    Args:
        role: "hacker" | "payload_specialist"

    Returns:
        System prompt completo listo para el LLM.
    """
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe en hacking_tools. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )
    return f"{HACKING_TOOLS_BASE}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
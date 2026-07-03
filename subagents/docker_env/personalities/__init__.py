"""
subagents/docker_env/personalities/__init__.py
Exporta build_personality(role) para el subagente docker_env.
"""

from __future__ import annotations
from subagents.docker_env.personalities.base            import DOCKER_ENV_BASE
from subagents.docker_env.personalities.infra_engineer  import INFRA_ENGINEER_PERSONALITY

_PERSONALITIES: dict[str, str] = {
    "infra_engineer": INFRA_ENGINEER_PERSONALITY,
}


def build_personality(role: str) -> str:
    """
    Construye el system prompt completo para un rol del subagente.

    Args:
        role: "infra_engineer"

    Returns:
        System prompt completo listo para el LLM.

    Raises:
        ValueError: si el rol no existe.
    """
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe en docker_env. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )
    return f"{DOCKER_ENV_BASE}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
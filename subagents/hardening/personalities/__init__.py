"""
subagents/hardening/personalities/__init__.py
Exporta build_personality(role) para el subagente hardening.
"""

from subagents.hardening.personalities.base         import HARDENING_BASE
from subagents.hardening.personalities.hardener     import HARDENER_PERSONALITY
from subagents.hardening.personalities.cve_analyst  import CVE_ANALYST_PERSONALITY

_PERSONALITIES: dict[str, str] = {
    "hardener":    HARDENER_PERSONALITY,
    "cve_analyst": CVE_ANALYST_PERSONALITY,
}


def build_personality(role: str) -> str:
    """
    Construye el system prompt completo para un rol del subagente.

    Args:
        role: "hardener" | "cve_analyst"

    Returns:
        System prompt completo listo para el LLM.

    Raises:
        ValueError: si el rol no existe.
    """
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe en hardening. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )
    return f"{HARDENING_BASE}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
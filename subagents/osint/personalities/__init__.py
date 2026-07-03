"""
subagents/osint/personalities/__init__.py
Exporta build_personality(role) para el subagente osint.
"""

from __future__ import annotations
from subagents.osint.personalities.base          import OSINT_BASE
from subagents.osint.personalities.osint_analyst import OSINT_ANALYST_PERSONALITY

_PERSONALITIES: dict[str, str] = {
    "osint_analyst": OSINT_ANALYST_PERSONALITY,
}


def build_personality(role: str) -> str:
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe en osint. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )
    return f"{OSINT_BASE}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
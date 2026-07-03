"""
subagents/forensics/personalities/__init__.py
Exporta build_personality(role) para el subagente forensics.
"""

from __future__ import annotations
from subagents.forensics.personalities.base             import FORENSICS_BASE
from subagents.forensics.personalities.forensic_analyst import FORENSIC_ANALYST_PERSONALITY

_PERSONALITIES: dict[str, str] = {
    "forensic_analyst": FORENSIC_ANALYST_PERSONALITY,
}


def build_personality(role: str) -> str:
    if role not in _PERSONALITIES:
        raise ValueError(
            f"Personalidad '{role}' no existe en forensics. "
            f"Disponibles: {list(_PERSONALITIES.keys())}"
        )
    return f"{FORENSICS_BASE}\n\n{_PERSONALITIES[role]}"


__all__ = ["build_personality"]
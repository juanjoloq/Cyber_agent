"""
skills/__init__.py
Registro central de skills del agente principal.

Cada skill es una capacidad puntual que el dispatcher activa
cuando el router lo incluye en el plan de operación.

Uso directo:
    from skills import get_skill, SkillRegistry
    skill = get_skill("recon", llm=llm)
    result = await skill.run({"target": "192.168.1.1"})

Uso via registro (para el dispatcher):
    from skills import SKILL_REGISTRY
    handler = SKILL_REGISTRY["recon"]
"""

from __future__ import annotations

from typing import Any, TYPE_CHECKING

from skills.recon.recon                       import ReconSkill
from skills.vuln_analysis.vuln_analysis       import VulnAnalysisSkill
from skills.exploit_research.exploit_research import ExploitResearchSkill
from skills.remediation.remediation           import RemediationSkill
from skills.code_scan.code_scan               import CodeScanSkill

if TYPE_CHECKING:
    from services.llm.factory import BaseLLM


# ── Clases exportadas ─────────────────────────────────────────
__all__ = [
    "ReconSkill",
    "VulnAnalysisSkill",
    "ExploitResearchSkill",
    "RemediationSkill",
    "CodeScanSkill",
    "get_skill",
    "SKILL_REGISTRY",
]


# ── Mapa nombre → clase ───────────────────────────────────────
_SKILL_CLASSES: dict[str, type] = {
    "recon":            ReconSkill,
    "vuln_analysis":    VulnAnalysisSkill,
    "exploit_research": ExploitResearchSkill,
    "remediation":      RemediationSkill,
    "code_scan":        CodeScanSkill
}


def get_skill(name: str, llm: "BaseLLM | None" = None) -> Any:
    """
    Instancia un skill por nombre.

    Args:
        name: Nombre del skill ("recon", "vuln_analysis", etc.)
        llm:  Instancia LLM a inyectar. Si None, usa el proveedor por defecto.

    Returns:
        Instancia del skill lista para llamar a .run(params).

    Raises:
        ValueError: si el nombre no está registrado.
    """
    if name not in _SKILL_CLASSES:
        raise ValueError(
            f"Skill '{name}' no registrado. "
            f"Disponibles: {list(_SKILL_CLASSES.keys())}"
        )
    cls = _SKILL_CLASSES[name]
    return cls(llm=llm) if llm else cls()


# ── Registro para el dispatcher ───────────────────────────────
# El dispatcher usa este registro para crear handlers async en tiempo de init.
# Formato: { "skill_name": clase_del_skill }
SKILL_REGISTRY: dict[str, type] = dict(_SKILL_CLASSES)
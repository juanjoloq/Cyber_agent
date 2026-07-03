"""
subagents/hardening/__init__.py
Subagente especializado en hardening, CVE lookup y plan de parches.

Uso desde el orquestador principal:
    from subagents.hardening import HardeningAgent, register_handlers

    # Uso directo
    agent = HardeningAgent(llm=llm, memory=memory)
    result = await agent.run(target="192.168.1.1", context={...})

    # Registro en dispatcher
    register_handlers(dispatcher, llm=llm, memory=memory)
"""

from subagents.hardening.core   import HardeningAgent
from subagents.hardening.router import HardeningRouter, HardeningMode

__all__ = ["HardeningAgent", "HardeningRouter", "HardeningMode", "register_handlers"]


def register_handlers(dispatcher, llm=None, memory=None) -> None:
    """
    Registra los handlers del subagente en el dispatcher del agente principal.

    Args:
        dispatcher: Instancia de StepDispatcher del agente principal.
        llm:        Instancia LLM compartida.
        memory:     Instancia MemoryService de la sesión.
    """
    agent = HardeningAgent(llm=llm, memory=memory)

    async def config_hardener_handler(params: dict) -> dict:
        return await agent._config_hardener.run(params)

    async def cve_lookup_handler(params: dict) -> dict:
        return await agent._cve_lookup.run(params)

    async def patch_advisor_handler(params: dict) -> dict:
        return await agent._patch_advisor.run(params)

    dispatcher.register("hardening", "config_hardener", config_hardener_handler)
    dispatcher.register("hardening", "cve_lookup",      cve_lookup_handler)
    dispatcher.register("hardening", "patch_advisor",   patch_advisor_handler)
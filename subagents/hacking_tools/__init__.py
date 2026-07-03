"""
subagents/hacking_tools/__init__.py
Subagente especializado en herramientas de hacking ofensivo.

Uso desde el orquestador principal:
    from subagents.hacking_tools import HackingToolsAgent

    agent = HackingToolsAgent(llm=llm, memory=memory)
    result = await agent.run(
        target  = "172.20.0.3",
        context = {
            "open_ports":    [...],
            "findings":      [...],
            "technologies":  {"os": "linux", "db": "mysql"},
        },
        mode = "full",
    )

Registro en el dispatcher del agente principal:
    from subagents.hacking_tools import HackingToolsAgent, register_handlers

    register_handlers(dispatcher, llm=llm, memory=memory)
"""

from subagents.hacking_tools.core   import HackingToolsAgent
from subagents.hacking_tools.router import HackingToolsRouter, HackingMode

__all__ = ["HackingToolsAgent", "HackingToolsRouter", "HackingMode", "register_handlers"]


def register_handlers(dispatcher, llm=None, memory=None) -> None:
    """
    Registra los handlers del subagente en el dispatcher del agente principal.
    Llama a esto en main.py después de crear el OrchestratorAgent.

    Args:
        dispatcher: Instancia de StepDispatcher del agente principal.
        llm:        Instancia LLM compartida.
        memory:     Instancia MemoryService de la sesión.
    """
    agent = HackingToolsAgent(llm=llm, memory=memory)

    async def brute_force_handler(params: dict) -> dict:
        return await agent._brute_force.run(params)

    async def payload_gen_handler(params: dict) -> dict:
        return await agent._payload_gen.run(params)

    async def web_attack_handler(params: dict) -> dict:
        return await agent._web_attack.run(params)

    dispatcher.register("hacking_tools", "brute_force",  brute_force_handler)
    dispatcher.register("hacking_tools", "payload_gen",  payload_gen_handler)
    dispatcher.register("hacking_tools", "web_attack",   web_attack_handler)
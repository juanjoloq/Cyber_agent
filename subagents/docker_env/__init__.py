"""
subagents/docker_env/__init__.py
Subagente especializado en gestión de entornos Docker seguros.

Uso desde el orquestador principal:
    from subagents.docker_env import DockerEnvAgent, register_handlers

    # Uso directo
    agent = DockerEnvAgent(llm=llm, memory=memory)
    result = await agent.run(session_id="abc123", context={"target": "192.168.1.1"})

    # Registro en dispatcher
    register_handlers(dispatcher, llm=llm, memory=memory)
"""

from subagents.docker_env.core   import DockerEnvAgent
from subagents.docker_env.router import DockerEnvRouter, DockerEnvMode

__all__ = ["DockerEnvAgent", "DockerEnvRouter", "DockerEnvMode", "register_handlers"]


def register_handlers(dispatcher, llm=None, memory=None) -> None:
    """
    Registra los handlers del subagente en el dispatcher del agente principal.

    Args:
        dispatcher: Instancia de StepDispatcher del agente principal.
        llm:        Instancia LLM compartida.
        memory:     Instancia MemoryService de la sesión.
    """
    agent = DockerEnvAgent(llm=llm, memory=memory)

    async def sandbox_setup_handler(params: dict) -> dict:
        # Inyectar session_id desde params o desde memory
        if not params.get("session_id") and memory:
            params["session_id"] = memory.session_id
        return await agent._sandbox_setup.run(params)

    async def network_isolation_handler(params: dict) -> dict:
        if not params.get("session_id") and memory:
            params.setdefault("network_name", f"cyberagent_{memory.session_id}")
        return await agent._network_isolation.run(params)

    async def lab_manager_handler(params: dict) -> dict:
        if not params.get("session_id") and memory:
            params["session_id"] = memory.session_id
        return await agent._lab_manager.run(params)

    dispatcher.register("docker_env", "sandbox_setup",      sandbox_setup_handler)
    dispatcher.register("docker_env", "network_isolation",  network_isolation_handler)
    dispatcher.register("docker_env", "lab_manager",        lab_manager_handler)
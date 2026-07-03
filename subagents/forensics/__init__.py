"""
subagents/forensics/__init__.py
Subagente especializado en analisis forense post-explotacion.

Uso:
    from subagents.forensics import ForensicsAgent, register_handlers
    register_handlers(dispatcher, llm=llm, memory=memory)
"""

from subagents.forensics.core   import ForensicsAgent
from subagents.forensics.router import ForensicsRouter, ForensicsMode

__all__ = ["ForensicsAgent", "ForensicsRouter", "ForensicsMode", "register_handlers"]


def register_handlers(dispatcher, llm=None, memory=None) -> None:
    """Registra los handlers del subagente en el dispatcher del agente principal."""
    agent = ForensicsAgent(llm=llm, memory=memory)

    async def traffic_analysis_handler(params: dict) -> dict:
        # Enriquecer con attacker_id del sandbox si existe en memoria
        if not params.get("container_id") and memory:
            log = memory.get_action_log()
            for entry in reversed(log):
                if entry.get("skill") == "sandbox_setup" and entry.get("success"):
                    raw = entry.get("raw_output", {})
                    if isinstance(raw, dict):
                        attacker_id = raw.get("output", {}).get("attacker_id", "")
                        if attacker_id:
                            params["container_id"] = attacker_id
                            break
        return await agent._traffic_analysis.run(params)

    async def log_parser_handler(params: dict) -> dict:
        # Usar nombre del contenedor target del lab
        params.setdefault("container_name", "cyberagent_target")
        return await agent._log_parser.run(params)

    async def artifact_extractor_handler(params: dict) -> dict:
        params.setdefault("container_name", "cyberagent_target")
        return await agent._artifact_extractor.run(params)

    dispatcher.register("forensics", "traffic_analysis",  traffic_analysis_handler)
    dispatcher.register("forensics", "log_parser",        log_parser_handler)
    dispatcher.register("forensics", "artifact_extractor",artifact_extractor_handler)
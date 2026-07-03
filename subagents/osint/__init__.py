"""
subagents/osint/__init__.py
Subagente especializado en reconocimiento pasivo (OSINT).

Uso:
    from subagents.osint import OSINTAgent, register_handlers
    register_handlers(dispatcher, llm=llm, memory=memory)
"""

from subagents.osint.core   import OSINTAgent
from subagents.osint.router import OSINTRouter, OSINTMode

__all__ = ["OSINTAgent", "OSINTRouter", "OSINTMode", "register_handlers"]


def register_handlers(dispatcher, llm=None, memory=None) -> None:
    """Registra los handlers del subagente en el dispatcher del agente principal."""
    agent = OSINTAgent(llm=llm, memory=memory)

    async def dns_enum_handler(params: dict) -> dict:
        return await agent._dns_enum.run(params)

    async def subdomain_finder_handler(params: dict) -> dict:
        return await agent._subdomain_finder.run(params)

    async def metadata_extractor_handler(params: dict) -> dict:
        # Enriquecer con subdominios activos si dns_enum ya corrio
        if memory:
            log = memory.get_action_log()
            for entry in reversed(log):
                if entry.get("skill") == "subdomain_finder" and entry.get("success"):
                    raw = entry.get("raw_output", {})
                    if isinstance(raw, dict):
                        subs = raw.get("output", {}).get("active_subdomains", [])
                        if subs:
                            params.setdefault("active_subdomains", subs)
                            break
        return await agent._metadata_extractor.run(params)

    dispatcher.register("osint", "dns_enum",            dns_enum_handler)
    dispatcher.register("osint", "subdomain_finder",    subdomain_finder_handler)
    dispatcher.register("osint", "metadata_extractor",  metadata_extractor_handler)
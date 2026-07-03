"""
subagents/__init__.py
Registro central de subagentes del sistema.

Cada subagente se registra aquí con su función register_handlers()
que conecta sus skills al dispatcher del orquestador principal.

Uso en main.py:
    from subagents import register_all_subagents
    register_all_subagents(dispatcher, llm=llm, memory=memory)

Uso individual:
    from subagents import register_subagent
    register_subagent("hacking_tools", dispatcher, llm=llm, memory=memory)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from agent.dispatcher import StepDispatcher
    from services.llm.factory import BaseLLM
    from services.memory import MemoryService

# Tipo correcto para funciones register_handlers
RegisterFn = Callable[..., None]


def _get_registry() -> dict[str, RegisterFn]:
    """
    Importación diferida — evita errores si algún subagente tiene
    dependencias opcionales no instaladas.
    """
    registry: dict[str, RegisterFn] = {}

    try:
        from subagents.hacking_tools import register_handlers as ht_register
        registry["hacking_tools"] = ht_register
    except ImportError as e:
        print(f"[subagents] hacking_tools no disponible: {e}")

    try:
        from subagents.hardening import register_handlers as h_register
        registry["hardening"] = h_register
    except ImportError as e:
        print(f"[subagents] hardening no disponible: {e}")

    try:
        from subagents.docker_env import register_handlers as de_register
        registry["docker_env"] = de_register
    except ImportError as e:
        print(f"[subagents] docker_env no disponible: {e}")

    try:
        from subagents.pentest import register_handlers as pt_register
        registry["pentest"] = pt_register
    except ImportError as e:
        print(f"[subagents] pentest no disponible: {e}")

    try:
        from subagents.forensics import register_handlers as fs_register
        registry["forensics"] = fs_register
    except ImportError as e:
        print(f"[subagents] forensics no disponible: {e}")

    try:
        from subagents.osint import register_handlers as osint_register
        registry["osint"] = osint_register
    except ImportError as e:
        print(f"[subagents] osint no disponible: {e}")

    return registry


def register_all_subagents(
    dispatcher: "StepDispatcher",
    llm:        "BaseLLM | None"        = None,
    memory:     "MemoryService | None"  = None,
) -> list[str]:
    """
    Registra todos los subagentes disponibles en el dispatcher.
    Los subagentes no disponibles se omiten con un warning.

    Args:
        dispatcher: StepDispatcher del agente principal.
        llm:        Instancia LLM compartida (cada subagente crea la suya si no se pasa).
        memory:     MemoryService de la sesión activa.

    Returns:
        Lista de nombres de subagentes registrados exitosamente.
    """
    registry   = _get_registry()
    registered = []

    for name, register_fn in registry.items():
        try:
            register_fn(dispatcher, llm=llm, memory=memory)
            registered.append(name)
            print(f"[subagents] ✓ {name} registrado")
        except Exception as exc:
            print(f"[subagents] ✗ {name} falló al registrar: {exc}")

    return registered


def register_subagent(
    name:       str,
    dispatcher: "StepDispatcher",
    llm:        "BaseLLM | None"       = None,
    memory:     "MemoryService | None" = None,
) -> bool:
    """
    Registra un subagente específico por nombre.

    Args:
        name:       Nombre del subagente (ej: "hacking_tools").
        dispatcher: StepDispatcher del agente principal.
        llm:        Instancia LLM compartida.
        memory:     MemoryService de la sesión.

    Returns:
        True si se registró correctamente, False si no está disponible.
    """
    registry = _get_registry()

    if name not in registry:
        print(f"[subagents] '{name}' no encontrado. Disponibles: {list(registry.keys())}")
        return False

    try:
        registry[name](dispatcher, llm=llm, memory=memory)
        return True
    except Exception as exc:
        print(f"[subagents] Error registrando '{name}': {exc}")
        return False


def list_available() -> list[str]:
    """Retorna los nombres de los subagentes disponibles para registrar."""
    return list(_get_registry().keys())


__all__ = [
    "register_all_subagents",
    "register_subagent",
    "list_available",
]
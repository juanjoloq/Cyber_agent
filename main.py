"""
cyber_agent — entrypoint principal
Uso:
    python main.py                        # modo interactivo
    python main.py --target 192.168.1.1   # target directo
    python main.py --session abc123       # retomar sesión
"""

import argparse
import asyncio
import sys
from pathlib import Path

# ── Asegurar que la raíz del proyecto esté en sys.path ────────
# Necesario en Windows y cuando se corre desde directorios distintos.
# Permite que todos los imports absolutos (agent, skills, services...)
# se resuelvan correctamente sin instalar el paquete.
_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
# ─────────────────────────────────────────────────────────────

from config.settings import settings
from agent.core import OrchestratorAgent
from services.memory import MemoryService
from services.llm.factory import get_llm
from subagents import register_all_subagents


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cyber-agent",
        description="Agente de ciberseguridad multi-subagente",
    )
    parser.add_argument(
        "--target",
        type=str,
        help="IP, dominio o rango CIDR objetivo (ej: 192.168.1.1, example.com)",
    )
    parser.add_argument(
        "--scope",
        type=str,
        nargs="+",
        help="IPs/dominios adicionales dentro del scope autorizado",
    )
    parser.add_argument(
        "--session",
        type=str,
        default=None,
        help="ID de sesión previa para continuar (ej: abc123)",
    )
    parser.add_argument(
        "--mode",
        choices=["recon", "full", "exploit", "report", "code"],
        default="full",
        help="Modo de operación (default: full). 'code' para análisis de código fuente.",
    )
    parser.add_argument(
        "--llm",
        choices=["anthropic", "enterprise"],
        default=settings.default_llm_provider,
        help="Proveedor LLM a usar (default: desde .env)",
    )
    parser.add_argument(
        "--code-scan",
        type=str,
        default=None,
        metavar="RUTA",
        help="Ruta a proyecto o archivo para análisis de vulnerabilidades en código",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simula el plan sin ejecutar acciones reales",
    )
    return parser.parse_args()


def print_banner() -> None:
    banner = """
╔═══════════════════════════════════════════════╗
║          C Y B E R   A G E N T  v1.0          ║
║     Agente de ciberseguridad multi-subagente  ║
╚═══════════════════════════════════════════════╝
"""
    print(banner)


async def interactive_mode(agent: OrchestratorAgent) -> None:
    """Modo interactivo — acepta targets en tiempo real."""
    print("Modo interactivo. Escribe 'exit' para salir.\n")

    while True:
        try:
            target = input("🎯 Target > ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nSaliendo...")
            break

        if target.lower() in ("exit", "quit", "q"):
            print("Sesión finalizada.")
            break

        if not target:
            continue

        await run_target(agent, target)


async def run_target(agent: OrchestratorAgent, target: str) -> None:
    """Ejecuta el pipeline completo sobre un target."""
    print(f"\n[→] Iniciando análisis sobre: {target}\n")
    try:
        result = await agent.run(target)
        print("\n" + "═" * 50)
        print(result.get("summary", "Sin resumen disponible"))
        print("═" * 50 + "\n")
    except KeyboardInterrupt:
        print("\n[!] Análisis interrumpido por el usuario.")
    except Exception as exc:
        print(f"\n[✗] Error durante el análisis: {exc}")
        if settings.debug:
            raise


async def main() -> None:
    print_banner()
    args = parse_args()

    # Validar que existe .env con configuración mínima
    if not settings.is_valid():
        print("[✗] Configuración incompleta. Revisa tu .env")
        print(f"    Proveedor activo: {args.llm}")
        sys.exit(1)

    # Inicializar servicios
    memory = MemoryService(session_id=args.session)
    llm    = get_llm(args.llm)
    agent  = OrchestratorAgent(
        memory=memory,
        llm_provider=args.llm,
        mode=args.mode,
        extra_scope=args.scope or [],
        dry_run=args.dry_run,
        code_scan_path=args.code_scan,
    )

    # Registrar subagentes reales en el dispatcher
    # Cada subagente registrado reemplaza el fallback LLM para sus skills
    registered = register_all_subagents(
        dispatcher=agent._dispatcher,
        llm=llm,
        memory=memory,
    )
    if registered:
        print(f"[→] Subagentes activos: {', '.join(registered)}")
        # Mostrar handlers registrados en modo debug
        handlers = agent._dispatcher.registered_handlers()
        if handlers and settings.debug:
            print(f"[→] Handlers en dispatcher: {handlers}")

    # En modo code sin target de red, usar "localhost" como target dummy
    target = args.target
    if args.mode == "code" and not target:
        target = "localhost"

    if target:
        # Modo directo: target pasado por argumento
        await run_target(agent, target)
    else:
        # Modo interactivo
        await interactive_mode(agent)

    # Guardar sesión al finalizar
    memory.save()
    print(f"[✓] Sesión guardada: {memory.session_id}")


if __name__ == "__main__":
    asyncio.run(main())
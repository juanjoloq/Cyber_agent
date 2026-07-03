"""
subagents/docker_env/skills/sandbox_setup/sandbox_setup.py
SandboxSetupSkill — crea y verifica el entorno sandbox completo.

Flujo:
    run(params)
      ├─ 1. DockerProbe.check()        → verifica Docker disponible (determinista)
      ├─ 2. NetworkManager.create()    → red interna aislada (determinista)
      ├─ 3. ContainerManager.start()   → attacker + target (determinista)
      ├─ 4. HealthChecker.verify()     → verifica que todo está activo (determinista)
      └─ 5. LLM.generate_json()        → reporte de estado + hallazgos
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.docker_env.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Imágenes Docker del proyecto
_ATTACKER_IMAGE = "cyberagent/kali-tools:latest"
_TARGET_IMAGE   = "cyberagent/target-lab:latest"

# Subnet base — el tercer octeto varía por sesión para evitar colisiones
_SUBNET_BASE    = "172.20"


@dataclass
class SandboxState:
    """Estado del sandbox creado — fuente de verdad para el output."""
    session_id:      str
    docker_available:bool        = False
    docker_version:  str         = ""
    network_name:    str         = ""
    network_subnet:  str         = ""
    attacker_ip:     str         = ""
    attacker_id:     str         = ""
    target_ip:       str         = ""
    target_id:       str         = ""
    target_services: list[dict]  = field(default_factory=list)
    sandbox_active:  bool        = False
    cleanup_command: str         = ""
    errors:          list[str]   = field(default_factory=list)


class SandboxSetupSkill:
    """
    Skill de setup del sandbox Docker para el subagente docker_env.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("infra_engineer")

    async def run(self, params: dict) -> dict:
        """
        Levanta el sandbox completo para la sesión.

        Args:
            params: Dict con:
                - session_id (str): ID de la sesión activa.
                - target (str): IP o dominio del target principal.
                - with_target_container (bool): Levantar contenedor target vulnerable.
                - context (str)

        Returns:
            Dict con estado del sandbox, IPs asignadas y cleanup_command.
        """
        session_id           = params.get("session_id", "default")
        with_target          = params.get("with_target_container", False)
        context              = params.get("context", "")

        state = SandboxState(session_id=session_id)

        # 1. Verificar Docker
        probe = DockerProbe()
        state.docker_available = probe.is_available()
        state.docker_version   = probe.version()

        if not state.docker_available:
            # No bloquear el pipeline — reportar y continuar
            return self._no_docker_result(session_id, context)

        # 2. Calcular subnet única para la sesión
        octet          = _session_octet(session_id)
        state.network_name   = f"cyberagent_{session_id}"
        state.network_subnet = f"{_SUBNET_BASE}.{octet}.0/24"
        state.attacker_ip    = f"{_SUBNET_BASE}.{octet}.2"
        state.target_ip      = f"{_SUBNET_BASE}.{octet}.3"

        # 3. Crear red interna
        net_mgr = NetworkManager()
        net_ok, net_err = net_mgr.create(
            name   = state.network_name,
            subnet = state.network_subnet,
        )
        if not net_ok:
            state.errors.append(f"Red: {net_err}")

        # 4. Levantar contenedor attacker
        con_mgr = ContainerManager()
        attacker_id, att_err = con_mgr.run(
            name        = f"{state.network_name}_attacker",
            image       = _ATTACKER_IMAGE,
            network     = state.network_name,
            ip          = state.attacker_ip,
            capabilities= ["NET_ADMIN", "NET_RAW"],
            volumes     = _workspace_volumes(session_id),
        )
        if attacker_id:
            state.attacker_id = attacker_id
        else:
            state.errors.append(f"Attacker: {att_err}")

        # 5. Levantar contenedor target si se solicitó
        if with_target and not state.errors:
            target_id, tgt_err = con_mgr.run(
                name        = f"{state.network_name}_target",
                image       = _TARGET_IMAGE,
                network     = state.network_name,
                ip          = state.target_ip,
            )
            if target_id:
                state.target_id      = target_id
                state.target_services= _TARGET_SERVICES
            else:
                state.errors.append(f"Target: {tgt_err}")

        # 6. Verificar estado
        checker = HealthChecker()
        state.sandbox_active = checker.verify(state)

        # 7. Construir cleanup_command
        state.cleanup_command = _build_cleanup_cmd(state)

        # 8. LLM genera el reporte de estado
        prompt = _build_prompt(state, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _state_to_result(state),
        )

        # Garantizar que el output tiene el estado real
        result.setdefault("output", {}).update(_state_to_output(state))
        result.setdefault("metadata", {}).update({
            "session_id":     session_id,
            "created_at":     datetime.now(timezone.utc).isoformat(),
            "docker_version": state.docker_version,
        })

        return result

    def _no_docker_result(self, session_id: str, context: str) -> dict:
        """Resultado cuando Docker no está disponible."""
        return {
            "findings": [{
                "title":          "Docker no disponible — sandbox omitido",
                "severity":       "INFO",
                "description":    "Docker no está instalado o el daemon no está corriendo. "
                                  "El análisis continuará sin entorno aislado.",
                "evidence":       "docker info retornó error",
                "recommendation": "Instalar Docker Desktop o iniciar el servicio Docker.",
                "cve":            None,
            }],
            "output": {
                "docker_available": False,
                "sandbox_active":   False,
                "network_name":     "",
                "attacker_ip":      "",
                "target_ip":        "",
                "cleanup_command":  "",
            },
            "metadata": {"session_id": session_id, "docker_version": ""},
        }


# ═══════════════════════════════════════════════════════════
# COMPONENTES DETERMINISTAS
# ═══════════════════════════════════════════════════════════

class DockerProbe:
    """Verifica disponibilidad de Docker."""

    def is_available(self) -> bool:
        if not shutil.which("docker"):
            return False
        result = _run(["docker", "info"], timeout=10)
        return result.returncode == 0

    def version(self) -> str:
        result = _run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=5)
        return result.stdout.strip() if result.returncode == 0 else ""


class NetworkManager:
    """Gestiona redes Docker internas."""

    def create(self, name: str, subnet: str) -> tuple[bool, str]:
        """
        Crea una red Docker interna con subnet fija.
        Idempotente — si ya existe, la reutiliza.

        Returns:
            (success, error_message)
        """
        # Verificar si ya existe
        check = _run(["docker", "network", "inspect", name], timeout=5)
        if check.returncode == 0:
            return True, ""  # Ya existe — reutilizar

        result = _run([
            "docker", "network", "create",
            "--driver", "bridge",
            "--internal",                         # Sin acceso a internet
            "--subnet", subnet,
            name,
        ], timeout=15)

        if result.returncode != 0:
            return False, result.stderr.strip()
        return True, ""

    def remove(self, name: str) -> bool:
        result = _run(["docker", "network", "rm", name], timeout=10)
        return result.returncode == 0


class ContainerManager:
    """Gestiona contenedores Docker."""

    def run(
        self,
        name:         str,
        image:        str,
        network:      str,
        ip:           str,
        capabilities: list[str]  | None = None,
        volumes:      list[str]  | None = None,
        env_vars:     dict[str, str] | None = None,
    ) -> tuple[str, str]:
        """
        Lanza un contenedor. Idempotente — si ya existe y está corriendo, lo reutiliza.

        Returns:
            (container_id, error_message)
        """
        # Verificar si ya existe
        check = _run(["docker", "inspect", "--format", "{{.Id}}", name], timeout=5)
        if check.returncode == 0:
            container_id = check.stdout.strip()[:12]
            return container_id, ""

        cmd = [
            "docker", "run",
            "--detach",
            "--name", name,
            "--network", network,
            "--ip", ip,
        ]

        for cap in (capabilities or []):
            cmd.extend(["--cap-add", cap])

        for vol in (volumes or []):
            cmd.extend(["--volume", vol])

        for k, v in (env_vars or {}).items():
            cmd.extend(["--env", f"{k}={v}"])

        cmd.append(image)

        result = _run(cmd, timeout=30)
        if result.returncode != 0:
            return "", result.stderr.strip()

        container_id = result.stdout.strip()[:12]
        return container_id, ""

    def stop_and_remove(self, name: str) -> bool:
        result = _run(["docker", "rm", "-f", name], timeout=15)
        return result.returncode == 0

    def get_ip(self, container_id: str, network: str) -> str:
        fmt    = f"{{{{.NetworkSettings.Networks.{network}.IPAddress}}}}"
        result = _run(["docker", "inspect", "--format", fmt, container_id], timeout=5)
        return result.stdout.strip() if result.returncode == 0 else ""


class HealthChecker:
    """Verifica que el sandbox está operativo."""

    def verify(self, state: SandboxState) -> bool:
        if not state.docker_available:
            return False
        if state.errors:
            return False
        if not state.attacker_id:
            return False

        # Verificar que el contenedor attacker está corriendo
        result = _run([
            "docker", "inspect",
            "--format", "{{.State.Running}}",
            f"{state.network_name}_attacker",
        ], timeout=5)

        return result.returncode == 0 and result.stdout.strip() == "true"


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def _session_octet(session_id: str) -> int:
    """Genera un tercer octeto único (1-254) desde el session_id."""
    return (hash(session_id) % 254) + 1


def _workspace_volumes(session_id: str) -> list[str]:
    """Volúmenes para el contenedor attacker."""
    base = Path.cwd() / "reports" / "output" / session_id
    base.mkdir(parents=True, exist_ok=True)
    return [f"{base}:/workspace/evidence"]


def _build_cleanup_cmd(state: SandboxState) -> str:
    parts = []
    if state.attacker_id:
        parts.append(f"docker rm -f {state.network_name}_attacker")
    if state.target_id:
        parts.append(f"docker rm -f {state.network_name}_target")
    if state.network_name:
        parts.append(f"docker network rm {state.network_name}")
    return " && ".join(parts) if parts else ""


def _state_to_output(state: SandboxState) -> dict:
    return {
        "network_name":      state.network_name,
        "network_subnet":    state.network_subnet,
        "attacker_ip":       state.attacker_ip,
        "attacker_id":       state.attacker_id,
        "target_ip":         state.target_ip,
        "target_id":         state.target_id,
        "target_services":   state.target_services,
        "docker_available":  state.docker_available,
        "sandbox_active":    state.sandbox_active,
        "cleanup_command":   state.cleanup_command,
    }


def _state_to_result(state: SandboxState) -> dict:
    severity = "INFO" if state.sandbox_active else "HIGH"
    status   = "activo" if state.sandbox_active else "con errores"
    return {
        "findings": [{
            "title":          f"Sandbox {status}",
            "severity":       severity,
            "description":    f"Entorno Docker {'listo' if state.sandbox_active else 'con problemas'}.",
            "evidence":       f"Red: {state.network_name} | Attacker: {state.attacker_ip}",
            "recommendation": state.cleanup_command or "Revisar logs de Docker.",
            "cve":            None,
        }],
        "output": _state_to_output(state),
        "metadata": {},
    }


def _build_prompt(state: SandboxState, context: str) -> str:
    status_block = "\n".join([
        f"  Docker: {'disponible v' + state.docker_version if state.docker_available else 'NO disponible'}",
        f"  Red: {state.network_name} ({state.network_subnet})",
        f"  Attacker: {state.attacker_ip} (ID: {state.attacker_id or 'sin crear'})",
        f"  Target: {state.target_ip} (ID: {state.target_id or 'sin levantar'})",
        f"  Estado: {'ACTIVO' if state.sandbox_active else 'INACTIVO'}",
        f"  Errores: {state.errors or 'ninguno'}",
    ])
    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Genera el reporte de estado del sandbox Docker creado para la sesión.

Estado del entorno:
{status_block}
{context_block}

Cleanup command: {state.cleanup_command}

Instrucciones:
1. Si el sandbox está activo, reportar INFO con las IPs y el cleanup_command.
2. Si hay errores, reportar HIGH con el problema específico y cómo resolverlo.
3. Incluir el comando exacto para verificar que el contenedor attacker está corriendo.
4. Si Docker no está disponible, indicar cómo instalarlo según el OS del host.

Genera el JSON siguiendo exactamente el formato del SKILL.md.
""".strip()


_TARGET_SERVICES = [
    {"port": 22,   "service": "ssh",   "description": "SSH root:toor"},
    {"port": 21,   "service": "ftp",   "description": "FTP anónimo"},
    {"port": 80,   "service": "http",  "description": "Apache + DVWA"},
    {"port": 3306, "service": "mysql", "description": "MySQL sin contraseña"},
    {"port": 6379, "service": "redis", "description": "Redis sin autenticación"},
]
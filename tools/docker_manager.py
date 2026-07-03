"""
tools/docker_manager.py
DockerManager — crea, gestiona y destruye contenedores y redes Docker.

Responsabilidades:
  - Levantar el sandbox de análisis (contenedor Kali con herramientas).
  - Crear redes aisladas para que los contenedores no toquen la red real.
  - Ejecutar comandos dentro del contenedor de forma segura.
  - Destruir entornos al finalizar la sesión (cleanup garantizado).

Código 100% determinista — cero LLM.
Requiere: Docker instalado y el daemon corriendo.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class ContainerState(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    REMOVED = "removed"
    ERROR   = "error"


@dataclass
class ContainerInfo:
    container_id:   str
    name:           str
    image:          str
    state:          ContainerState
    network:        str = ""
    ip_address:     str = ""
    error:          str = ""


@dataclass
class ExecResult:
    command:    str
    stdout:     str
    stderr:     str
    exit_code:  int

    @property
    def success(self) -> bool:
        return self.exit_code == 0

    @property
    def output(self) -> str:
        """stdout limpio, con stderr como fallback."""
        return self.stdout.strip() or self.stderr.strip()


@dataclass
class SandboxEnvironment:
    """Entorno completo levantado para una sesión."""
    session_id:     str
    network_name:   str
    attacker:       ContainerInfo          # Contenedor con herramientas de ataque
    targets:        list[ContainerInfo] = field(default_factory=list)
    is_active:      bool = False


# ═══════════════════════════════════════════════════════════
# MANAGER
# ═══════════════════════════════════════════════════════════

class DockerManager:
    """
    Gestiona el ciclo de vida de contenedores y redes Docker.

    Uso:
        dm = DockerManager()
        env = dm.create_sandbox("session_abc123")
        result = dm.exec(env.attacker.container_id, "nmap -sV 172.20.0.2")
        dm.destroy_sandbox(env)
    """

    # Imagen base con herramientas de seguridad preinstaladas
    ATTACKER_IMAGE = "cyberagent/kali-tools:latest"
    # Imagen de target vulnerable para labs
    TARGET_IMAGE   = "cyberagent/target-lab:latest"
    # Prefijo de red para aislar entornos
    NETWORK_SUBNET = "172.20.0.0/16"

    def __init__(self, timeout: int = 30) -> None:
        self._timeout = timeout
        self._docker  = shutil.which("docker") or "docker"

    def is_available(self) -> bool:
        """Verifica si Docker está instalado y el daemon está corriendo."""
        result = self._run(["docker", "info"], capture=True)
        return result.exit_code == 0

    # ── Sandbox completo ──────────────────────────────────────

    def create_sandbox(self, session_id: str) -> SandboxEnvironment:
        """
        Crea un entorno sandbox completo:
          1. Red aislada para la sesión.
          2. Contenedor attacker con herramientas.

        Args:
            session_id: ID de sesión para nombrar recursos.

        Returns:
            SandboxEnvironment con los contenedores levantados.
        """
        network_name = f"cyberagent_{session_id}"

        # 1. Crear red aislada
        self.create_network(network_name)

        # 2. Levantar contenedor attacker
        attacker_name = f"attacker_{session_id}"
        attacker = self.run_container(
            name=attacker_name,
            image=self.ATTACKER_IMAGE,
            network=network_name,
            detach=True,
            remove_on_exit=False,
            extra_args=["--cap-add=NET_ADMIN", "--cap-add=NET_RAW"],
        )

        env = SandboxEnvironment(
            session_id=session_id,
            network_name=network_name,
            attacker=attacker,
            is_active=attacker.state == ContainerState.RUNNING,
        )
        return env

    def add_target_container(
        self,
        env: SandboxEnvironment,
        image: str | None = None,
        name: str | None = None,
    ) -> ContainerInfo:
        """
        Añade un contenedor target vulnerable al sandbox.

        Args:
            env:   SandboxEnvironment activo.
            image: Imagen Docker del target (default: TARGET_IMAGE).
            name:  Nombre del contenedor.

        Returns:
            ContainerInfo del target creado.
        """
        target_image = image or self.TARGET_IMAGE
        target_name  = name or f"target_{env.session_id}_{len(env.targets)+1}"

        container = self.run_container(
            name=target_name,
            image=target_image,
            network=env.network_name,
            detach=True,
            remove_on_exit=False,
        )
        env.targets.append(container)
        return container

    def destroy_sandbox(self, env: SandboxEnvironment) -> bool:
        """
        Destruye completamente el sandbox:
          - Para y elimina todos los contenedores.
          - Elimina la red aislada.

        Args:
            env: SandboxEnvironment a destruir.

        Returns:
            True si todo se limpió correctamente.
        """
        success = True

        # Eliminar attacker
        if env.attacker.container_id:
            success &= self.remove_container(env.attacker.container_id)

        # Eliminar targets
        for target in env.targets:
            if target.container_id:
                success &= self.remove_container(target.container_id)

        # Eliminar red
        success &= self.remove_network(env.network_name)
        env.is_active = False
        return success

    # ── Operaciones de contenedor ─────────────────────────────

    def run_container(
        self,
        name: str,
        image: str,
        network: str = "bridge",
        detach: bool = True,
        remove_on_exit: bool = True,
        extra_args: list[str] | None = None,
        env_vars: dict[str, str] | None = None,
    ) -> ContainerInfo:
        """
        Lanza un contenedor Docker.

        Returns:
            ContainerInfo con ID, estado e IP.
        """
        cmd = [self._docker, "run", "--name", name, "--network", network]

        if detach:
            cmd.append("-d")
        if remove_on_exit:
            cmd.append("--rm")

        if env_vars:
            for k, v in env_vars.items():
                cmd.extend(["-e", f"{k}={v}"])

        if extra_args:
            cmd.extend(extra_args)

        cmd.append(image)

        result = self._run(cmd, capture=True)

        if not result.success:
            return ContainerInfo(
                container_id="",
                name=name,
                image=image,
                state=ContainerState.ERROR,
                error=result.stderr,
            )

        container_id = result.stdout.strip()[:12]
        ip = self._get_container_ip(container_id, network)

        return ContainerInfo(
            container_id=container_id,
            name=name,
            image=image,
            state=ContainerState.RUNNING,
            network=network,
            ip_address=ip,
        )

    def exec(
        self,
        container_id: str,
        command: str,
        timeout: int | None = None,
    ) -> ExecResult:
        """
        Ejecuta un comando dentro de un contenedor corriendo.

        Args:
            container_id: ID o nombre del contenedor.
            command:      Comando shell a ejecutar.
            timeout:      Timeout en segundos (default: self._timeout).

        Returns:
            ExecResult con stdout, stderr y exit_code.
        """
        cmd = [self._docker, "exec", container_id, "sh", "-c", command]
        return self._run(cmd, capture=True, timeout=timeout or self._timeout)

    def stop_container(self, container_id: str) -> bool:
        result = self._run([self._docker, "stop", container_id], capture=True)
        return result.success

    def remove_container(self, container_id: str) -> bool:
        # Forzar eliminación aunque esté corriendo
        result = self._run(
            [self._docker, "rm", "-f", container_id],
            capture=True,
        )
        return result.success

    def get_container_state(self, container_id: str) -> ContainerState:
        result = self._run(
            [self._docker, "inspect", "--format", "{{.State.Status}}", container_id],
            capture=True,
        )
        if not result.success:
            return ContainerState.REMOVED
        raw = result.stdout.strip()
        return ContainerState(raw) if raw in ContainerState._value2member_map_ else ContainerState.ERROR

    # ── Operaciones de red ────────────────────────────────────

    def create_network(
        self,
        name: str,
        driver: str = "bridge",
        internal: bool = True,
    ) -> bool:
        """
        Crea una red Docker aislada.

        Args:
            name:     Nombre de la red.
            driver:   Driver de red ("bridge", "overlay").
            internal: Si True, la red no tiene acceso a internet.

        Returns:
            True si se creó correctamente.
        """
        cmd = [self._docker, "network", "create", "--driver", driver]
        if internal:
            cmd.append("--internal")
        cmd.append(name)

        result = self._run(cmd, capture=True)
        return result.success

    def remove_network(self, name: str) -> bool:
        result = self._run(
            [self._docker, "network", "rm", name],
            capture=True,
        )
        return result.success

    def list_networks(self, prefix: str = "cyberagent_") -> list[str]:
        """Lista redes Docker que empiecen con el prefijo dado."""
        result = self._run(
            [self._docker, "network", "ls", "--format", "{{.Name}}"],
            capture=True,
        )
        if not result.success:
            return []
        return [
            n for n in result.stdout.splitlines()
            if n.startswith(prefix)
        ]

    # ── Helpers privados ──────────────────────────────────────

    def _get_container_ip(self, container_id: str, network: str) -> str:
        fmt = f"{{{{.NetworkSettings.Networks.{network}.IPAddress}}}}"
        result = self._run(
            [self._docker, "inspect", "--format", fmt, container_id],
            capture=True,
        )
        return result.stdout.strip() if result.success else ""

    def _run(
        self,
        cmd: list[str],
        capture: bool = False,
        timeout: int | None = None,
    ) -> ExecResult:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=capture,
                text=True,
                timeout=timeout or self._timeout,
            )
            return ExecResult(
                command=" ".join(cmd),
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                exit_code=proc.returncode,
            )
        except subprocess.TimeoutExpired:
            return ExecResult(
                command=" ".join(cmd),
                stdout="",
                stderr=f"Timeout: comando excedió {timeout or self._timeout}s",
                exit_code=1,
            )
        except FileNotFoundError:
            return ExecResult(
                command=" ".join(cmd),
                stdout="",
                stderr="Docker no está instalado o no está en PATH.",
                exit_code=127,
            )
        except Exception as exc:
            return ExecResult(
                command=" ".join(cmd),
                stdout="",
                stderr=str(exc),
                exit_code=1,
            )
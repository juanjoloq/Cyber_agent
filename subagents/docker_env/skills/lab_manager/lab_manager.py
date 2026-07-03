"""
subagents/docker_env/skills/lab_manager/lab_manager.py
LabManagerSkill — gestiona el ciclo de vida del laboratorio Docker.

Operaciones: status | exec | cleanup | restart
Flujo:
    run(params)
      ├─ 1. LabStateCollector.collect() → estado real de contenedores (determinista)
      ├─ 2. ActionExecutor.execute()    → ejecuta la acción solicitada (determinista)
      ├─ 3. _build_prompt()             → contexto con resultados reales
      └─ 4. LLM.generate_json()         → reporte de estado + hallazgos
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.docker_env.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

_EXEC_TIMEOUT = 120   # segundos — cortar comandos que se cuelguen


@dataclass
class ContainerInfo:
    name:   str
    status: str    # running | stopped | not_found | error
    ip:     str
    uptime: str
    role:   str    # attacker | target | monitor


@dataclass
class LabState:
    session_id:   str
    action:       str
    containers:   list[ContainerInfo] = field(default_factory=list)
    exec_output:  str  = ""
    exec_code:    int  = 0
    cleanup_done: bool = False
    freed:        list[str] = field(default_factory=list)
    error:        str  = ""


class LabManagerSkill:
    """
    Skill de gestión del laboratorio del subagente docker_env.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("infra_engineer")

    async def run(self, params: dict) -> dict:
        """
        Ejecuta la acción solicitada sobre el laboratorio.

        Args:
            params: Dict con:
                - session_id (str)
                - action (str): "status" | "exec" | "cleanup" | "restart"
                - command (str): Comando a ejecutar (solo para action=exec)
                - container (str): Nombre del contenedor (para restart)
                - context (str)

        Returns:
            Dict con estado de los contenedores, output de exec y metadata.
        """
        session_id = params.get("session_id", "")
        action     = params.get("action", "status").lower()
        command    = params.get("command", "")
        container  = params.get("container", "")
        context    = params.get("context", "")

        if not session_id:
            return _empty_result("No se proporcionó session_id.")

        prefix = f"cyberagent_{session_id}"
        state  = LabState(session_id=session_id, action=action)

        # 1. Recolectar estado actual de contenedores
        collector  = LabStateCollector()
        state.containers = collector.collect(prefix)

        # 2. Ejecutar acción
        executor = ActionExecutor()

        if action == "exec":
            attacker_name = f"{prefix}_attacker"
            state.exec_output, state.exec_code = executor.exec_in_container(
                container_name = attacker_name,
                command        = command,
            )

        elif action == "cleanup":
            state.freed, state.cleanup_done = executor.cleanup(prefix)

        elif action == "restart":
            target_name = container or f"{prefix}_target"
            ok, err = executor.restart(target_name)
            if not ok:
                state.error = err

        # 3. LLM genera reporte de estado
        prompt = _build_prompt(state, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _state_to_result(state),
        )

        result.setdefault("output", {}).update({
            "action":          state.action,
            "containers":      [_container_to_dict(c) for c in state.containers],
            "exec_output":     state.exec_output,
            "exec_exit_code":  state.exec_code,
            "cleanup_done":    state.cleanup_done,
            "resources_freed": state.freed,
        })
        result.setdefault("metadata", {}).update({
            "session_id": session_id,
            "action":     action,
            "timestamp":  datetime.now(timezone.utc).isoformat(),
        })

        return result


# ═══════════════════════════════════════════════════════════
# COMPONENTES DETERMINISTAS
# ═══════════════════════════════════════════════════════════

class LabStateCollector:
    """Recolecta el estado real de todos los contenedores de la sesión."""

    def collect(self, prefix: str) -> list[ContainerInfo]:
        """Lista todos los contenedores cuyo nombre empieza con el prefix."""
        result = _run([
            "docker", "ps", "-a",
            "--filter", f"name={prefix}",
            "--format", "{{.Names}}|{{.Status}}|{{.RunningFor}}",
        ], timeout=10)

        if result.returncode != 0:
            return []

        containers: list[ContainerInfo] = []
        for line in result.stdout.strip().splitlines():
            if not line.strip():
                continue
            parts  = line.split("|")
            name   = parts[0].strip()   if len(parts) > 0 else ""
            status = parts[1].strip()   if len(parts) > 1 else "unknown"
            uptime = parts[2].strip()   if len(parts) > 2 else ""

            is_running = "up" in status.lower()
            ip         = self._get_ip(name) if is_running else ""
            role       = _infer_role(name)

            containers.append(ContainerInfo(
                name   = name,
                status = "running" if is_running else "stopped",
                ip     = ip,
                uptime = uptime,
                role   = role,
            ))

        return containers

    @staticmethod
    def _get_ip(container_name: str) -> str:
        result = _run([
            "docker", "inspect",
            "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            container_name,
        ], timeout=5)
        return result.stdout.strip() if result.returncode == 0 else ""


class ActionExecutor:
    """Ejecuta acciones sobre los contenedores del laboratorio."""

    def exec_in_container(
        self,
        container_name: str,
        command:        str,
    ) -> tuple[str, int]:
        """
        Ejecuta un comando dentro del contenedor attacker.

        Returns:
            (output, exit_code)
        """
        if not command:
            return "Sin comando proporcionado.", 1

        result = _run([
            "docker", "exec",
            container_name,
            "sh", "-c", command,
        ], timeout=_EXEC_TIMEOUT)

        output = (result.stdout + result.stderr).strip()
        return output[:4000], result.returncode   # Truncar output largo

    def cleanup(self, prefix: str) -> tuple[list[str], bool]:
        """
        Elimina todos los contenedores y redes de la sesión.

        Returns:
            (lista_de_recursos_eliminados, success)
        """
        freed: list[str] = []

        # Eliminar contenedores
        ps_result = _run([
            "docker", "ps", "-a", "-q",
            "--filter", f"name={prefix}",
        ], timeout=10)

        if ps_result.returncode == 0 and ps_result.stdout.strip():
            container_ids = ps_result.stdout.strip().split()
            rm_result = _run(
                ["docker", "rm", "-f"] + container_ids,
                timeout=30,
            )
            if rm_result.returncode == 0:
                freed.extend([f"container:{cid[:8]}" for cid in container_ids])

        # Eliminar redes
        net_result = _run([
            "docker", "network", "ls", "-q",
            "--filter", f"name={prefix}",
        ], timeout=10)

        if net_result.returncode == 0 and net_result.stdout.strip():
            network_ids = net_result.stdout.strip().split()
            for nid in network_ids:
                rm = _run(["docker", "network", "rm", nid], timeout=10)
                if rm.returncode == 0:
                    freed.append(f"network:{nid[:8]}")

        return freed, len(freed) > 0

    def restart(self, container_name: str) -> tuple[bool, str]:
        result = _run(["docker", "restart", container_name], timeout=30)
        if result.returncode != 0:
            return False, result.stderr.strip()
        return True, ""


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def _infer_role(container_name: str) -> str:
    name = container_name.lower()
    if "attacker" in name: return "attacker"
    if "target"   in name: return "target"
    if "monitor"  in name: return "monitor"
    return "unknown"


def _container_to_dict(c: ContainerInfo) -> dict:
    return {
        "name":   c.name,
        "status": c.status,
        "ip":     c.ip,
        "uptime": c.uptime,
        "role":   c.role,
    }


def _state_to_result(state: LabState) -> dict:
    running = [c for c in state.containers if c.status == "running"]
    stopped = [c for c in state.containers if c.status == "stopped"]

    if stopped and not running:
        severity = "HIGH"
        title    = f"Todos los contenedores detenidos ({len(stopped)} stopped)"
    elif stopped:
        severity = "MEDIUM"
        title    = f"{len(stopped)} contenedor(es) detenido(s) inesperadamente"
    elif state.cleanup_done:
        severity = "INFO"
        title    = f"Cleanup completado — {len(state.freed)} recursos liberados"
    elif running:
        severity = "INFO"
        title    = f"Lab operativo — {len(running)} contenedor(es) activos"
    else:
        severity = "HIGH"
        title    = "Sin contenedores de la sesión encontrados"

    evidence_parts = [f"{c.role}: {c.status} ({c.ip})" for c in state.containers]
    evidence = " | ".join(evidence_parts) or "Sin contenedores detectados"

    return {
        "findings": [{
            "title":          title,
            "severity":       severity,
            "description":    f"Acción ejecutada: {state.action}. "
                              f"Running: {len(running)}, Stopped: {len(stopped)}.",
            "evidence":       evidence,
            "recommendation": "Verificar logs con: docker logs <container_name>",
            "cve":            None,
        }],
        "output":   {},
        "metadata": {},
    }


def _build_prompt(state: LabState, context: str) -> str:
    containers_block = "\n".join(
        f"  {c.role}: {c.name} — {c.status} | IP: {c.ip or 'N/A'} | {c.uptime}"
        for c in state.containers
    ) or "  Sin contenedores encontrados."

    exec_block = (
        f"\nResultado del comando ejecutado (exit_code={state.exec_code}):\n"
        f"  {state.exec_output[:500]}"
        if state.exec_output else ""
    )

    cleanup_block = (
        f"\nCleanup: {'completado' if state.cleanup_done else 'falló'} "
        f"— Recursos liberados: {state.freed}"
        if state.action == "cleanup" else ""
    )

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Genera el reporte de estado del laboratorio Docker.

Sesión   : {state.session_id}
Acción   : {state.action}
Error    : {state.error or "ninguno"}

Contenedores de la sesión:
{containers_block}
{exec_block}
{cleanup_block}
{context_block}

Instrucciones:
1. Si hay contenedores stopped inesperadamente → HIGH con comando para ver logs.
2. Si el exec falló (exit_code != 0) → incluir el error y cómo solucionarlo.
3. Si cleanup fue exitoso → INFO confirmando los recursos liberados.
4. Si el lab está operativo → INFO con IPs para usar en los siguientes pasos.
5. Incluir el comando de verificación exacto según el estado.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "action":          "status",
            "containers":      [],
            "exec_output":     "",
            "exec_exit_code":  0,
            "cleanup_done":    False,
            "resources_freed": [],
        },
        "metadata": {"error": reason},
    }
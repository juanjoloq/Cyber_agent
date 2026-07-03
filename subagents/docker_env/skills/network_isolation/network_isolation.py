"""
subagents/docker_env/skills/network_isolation/network_isolation.py
NetworkIsolationSkill — verifica y refuerza el aislamiento de red del sandbox.

Flujo:
    run(params)
      ├─ 1. NetworkInspector.inspect()  → estado real de la red (determinista)
      ├─ 2. IsolationScorer.score()     → puntuación 0-100 (determinista)
      ├─ 3. _build_prompt()             → contexto con estado real
      └─ 4. LLM.generate_json()         → hallazgos y recomendaciones
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.docker_env.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")


@dataclass
class NetworkState:
    network_name:          str
    exists:                bool        = False
    is_internal:           bool        = False
    has_gateway:           bool        = False
    subnet:                str         = ""
    connected_containers:  list[str]   = field(default_factory=list)
    internet_reachable:    bool        = False
    isolation_score:       int         = 0
    inspect_raw:           dict        = field(default_factory=dict)
    error:                 str         = ""


class NetworkIsolationSkill:
    """
    Skill de verificación de aislamiento de red del subagente docker_env.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("infra_engineer")

    async def run(self, params: dict) -> dict:
        """
        Verifica el aislamiento de red del sandbox.

        Args:
            params: Dict con:
                - network_name (str): Nombre de la red a verificar.
                - session_id (str)
                - attacker_id (str): ID del contenedor attacker para test de conectividad.
                - context (str)

        Returns:
            Dict con estado de aislamiento, score y hallazgos.
        """
        network_name  = params.get("network_name", "")
        session_id    = params.get("session_id", "")
        attacker_id   = params.get("attacker_id", "")
        context       = params.get("context", "")

        if not network_name:
            # Intentar construir el nombre desde session_id
            network_name = f"cyberagent_{session_id}" if session_id else ""

        if not network_name:
            return _empty_result("No se proporcionó network_name ni session_id.")

        # 1. Inspeccionar la red
        inspector = NetworkInspector()
        state     = inspector.inspect(network_name)

        # 2. Test de conectividad a internet (si hay contenedor attacker)
        if attacker_id and state.exists:
            state.internet_reachable = _test_internet(attacker_id)

        # 3. Calcular score de aislamiento
        scorer           = IsolationScorer()
        state.isolation_score = scorer.score(state)

        # 4. LLM genera hallazgos y recomendaciones
        prompt = _build_prompt(state, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _state_to_result(state),
        )

        result.setdefault("output", {}).update({
            "network_name":           state.network_name,
            "is_internal":            state.is_internal,
            "has_gateway":            state.has_gateway,
            "internet_reachable":     state.internet_reachable,
            "connected_containers":   state.connected_containers,
            "isolation_score":        state.isolation_score,
            "verify_command":         f"docker network inspect {network_name} | grep -i internal",
        })
        result.setdefault("metadata", {}).update({
            "session_id":   session_id,
            "network_name": network_name,
        })

        return result


# ═══════════════════════════════════════════════════════════
# COMPONENTES DETERMINISTAS
# ═══════════════════════════════════════════════════════════

class NetworkInspector:
    """Inspecciona el estado real de una red Docker."""

    def inspect(self, network_name: str) -> NetworkState:
        state = NetworkState(network_name=network_name)

        result = _run(["docker", "network", "inspect", network_name], timeout=10)
        if result.returncode != 0:
            state.error = f"Red '{network_name}' no encontrada."
            return state

        try:
            data = json.loads(result.stdout)
            if not data:
                state.error = "Respuesta vacía de docker inspect."
                return state

            net = data[0]
            state.exists      = True
            state.is_internal = net.get("Internal", False)
            state.inspect_raw = net

            # Gateway
            ipam = net.get("IPAM", {}).get("Config", [{}])
            gateway = ipam[0].get("Gateway", "") if ipam else ""
            state.has_gateway = bool(gateway)
            state.subnet      = ipam[0].get("Subnet", "") if ipam else ""

            # Contenedores conectados
            containers = net.get("Containers", {})
            state.connected_containers = [
                f"{v.get('Name', k[:8])} ({v.get('IPv4Address', '').split('/')[0]})"
                for k, v in containers.items()
            ]

        except (json.JSONDecodeError, KeyError, IndexError) as exc:
            state.error = f"Error parseando inspect: {exc}"

        return state


class IsolationScorer:
    """Calcula el score de aislamiento (0-100) de forma determinista."""

    def score(self, state: NetworkState) -> int:
        if not state.exists:
            return 0

        score = 100

        if not state.is_internal:
            score -= 50   # La brecha más grave — sin --internal
        if state.has_gateway:
            score -= 20   # Gateway configurado → posible ruta de escape
        if state.internet_reachable:
            score -= 30   # Confirmado que hay acceso a internet

        return max(0, score)


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _test_internet(container_id: str) -> bool:
    """
    Prueba si el contenedor puede llegar a internet.
    Usa curl con timeout corto para no bloquear el pipeline.
    """
    result = _run([
        "docker", "exec", container_id,
        "curl", "--silent", "--max-time", "3",
        "--output", "/dev/null",
        "https://1.1.1.1",
    ], timeout=8)
    return result.returncode == 0


def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def _state_to_result(state: NetworkState) -> dict:
    if not state.exists:
        severity = "HIGH"
        title    = f"Red '{state.network_name}' no encontrada"
        desc     = "El sandbox no está activo o la red fue eliminada."
    elif not state.is_internal:
        severity = "HIGH"
        title    = "Red lab SIN aislamiento (--internal ausente)"
        desc     = "La red no tiene el flag --internal. Los contenedores pueden acceder a internet."
    elif state.internet_reachable:
        severity = "CRITICAL"
        title    = "Brecha de aislamiento — internet accesible desde el sandbox"
        desc     = "El contenedor puede hacer conexiones externas a pesar del --internal."
    else:
        severity = "INFO"
        title    = f"Red '{state.network_name}' correctamente aislada"
        desc     = f"Isolation score: {state.isolation_score}/100. Sin brechas detectadas."

    return {
        "findings": [{
            "title":          title,
            "severity":       severity,
            "description":    desc,
            "evidence":       f"Internal: {state.is_internal} | Gateway: {state.has_gateway} | Internet: {state.internet_reachable}",
            "recommendation": "Recrear la red con --internal si el score < 80.",
            "cve":            None,
        }],
        "output":   {},
        "metadata": {},
    }


def _build_prompt(state: NetworkState, context: str) -> str:
    status = "\n".join([
        f"  Existe:             {state.exists}",
        f"  Interna (--internal): {state.is_internal}",
        f"  Gateway presente:   {state.has_gateway}",
        f"  Internet accesible: {state.internet_reachable}",
        f"  Subnet:             {state.subnet}",
        f"  Contenedores:       {state.connected_containers}",
        f"  Isolation score:    {state.isolation_score}/100",
        f"  Error:              {state.error or 'ninguno'}",
    ])
    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Analiza el estado de aislamiento de red del sandbox Docker.

Red: {state.network_name}
{status}
{context_block}

Instrucciones:
1. Si is_internal=false → hallazgo HIGH: la red no está aislada.
2. Si internet_reachable=true → hallazgo CRITICAL: brecha confirmada.
3. Si isolation_score < 80 → explicar qué está fallando y cómo corregirlo.
4. Incluir el comando exacto para recrear la red correctamente si hay problemas.
5. Si todo está bien → INFO con el verify_command para monitoreo continuo.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output":   {"isolation_score": 0, "is_internal": False},
        "metadata": {"error": reason},
    }
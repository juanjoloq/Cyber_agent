"""
subagents/forensics/skills/traffic_analysis/traffic_analysis.py
TrafficAnalysisSkill — análisis de tráfico de red para detectar actividad maliciosa.

Flujo:
    run(params)
      ├─ 1. TrafficCollector.collect() → captura o lee .pcap (determinista)
      ├─ 2. ProtocolDetector.detect()  → protocolos y patrones (determinista)
      ├─ 3. _build_prompt()            → contexto con hallazgos de sesión
      └─ 4. LLM.generate_json()        → análisis de impacto + timeline
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.forensics.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Puertos de protocolos inseguros conocidos
_INSECURE_PORTS = {
    21:   ("FTP",     "Credenciales en texto claro"),
    23:   ("Telnet",  "Todo el tráfico en texto claro"),
    80:   ("HTTP",    "Tráfico web sin cifrar"),
    3306: ("MySQL",   "Queries y datos en texto claro"),
    6379: ("Redis",   "Comandos y datos en texto claro"),
    5432: ("PostgreSQL", "Sin SSL por defecto"),
}


@dataclass
class TrafficSample:
    """Muestra de tráfico capturada o simulada."""
    source:         str    # "live" | "file" | "simulated"
    raw_output:     str    = ""
    protocols:      list[str] = field(default_factory=list)
    connections:    list[str] = field(default_factory=list)
    packets_count:  int    = 0
    error:          str    = ""


class TrafficAnalysisSkill:
    """
    Skill de análisis de tráfico del subagente forensics.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("forensic_analyst")

    async def run(self, params: dict) -> dict:
        """
        Analiza tráfico de red en busca de actividad maliciosa.

        Args:
            params: Dict con:
                - target (str): IP del target analizado.
                - pcap_file (str): Ruta a archivo .pcap (opcional).
                - container_id (str): ID del contenedor attacker para captura live.
                - findings (list[dict]): Hallazgos previos de pentest para correlación.
                - context (str)

        Returns:
            Dict con hallazgos de tráfico, timeline y metadata.
        """
        target       = params.get("target", "")
        pcap_file    = params.get("pcap_file", "")
        container_id = params.get("container_id", "")
        findings     = params.get("findings", [])
        context      = params.get("context", "")

        # 1. Recolectar muestra de tráfico
        collector = TrafficCollector()
        sample    = collector.collect(target, pcap_file, container_id)

        # 2. Detectar protocolos y patrones
        detector  = ProtocolDetector()
        detected  = detector.detect(sample, target)

        # 3. LLM analiza con contexto completo de la sesión
        prompt = _build_prompt(target, sample, detected, findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retornó JSON válido."),
        )

        result.setdefault("output", {}).update({
            "protocols_detected":     detected.get("protocols", []),
            "suspicious_connections": detected.get("suspicious", []),
            "cleartext_credentials":  detected.get("cleartext", []),
            "timeline":               detected.get("timeline", []),
            "pcap_available":         bool(pcap_file and Path(pcap_file).exists()),
            "tool_used":              sample.source,
        })
        result.setdefault("metadata", {}).update({
            "target":           target,
            "capture_source":   sample.source,
            "packets_analyzed": sample.packets_count,
        })

        return result


# ═══════════════════════════════════════════════════════════
# RECOLECTOR DE TRÁFICO
# ═══════════════════════════════════════════════════════════

class TrafficCollector:
    """Obtiene muestras de tráfico desde distintas fuentes."""

    def collect(
        self,
        target:       str,
        pcap_file:    str,
        container_id: str,
    ) -> TrafficSample:
        # Opción 1: archivo .pcap existente
        if pcap_file and Path(pcap_file).exists():
            return self._read_pcap(pcap_file)

        # Opción 2: captura live desde contenedor Docker
        if container_id and shutil.which("docker"):
            return self._capture_from_container(container_id, target)

        # Opción 3: tshark local
        if shutil.which("tshark") and target:
            return self._capture_local(target)

        # Fallback: simulado — LLM usa el contexto de la sesión
        return TrafficSample(source="simulated", error="Sin herramientas de captura disponibles.")

    def _read_pcap(self, pcap_file: str) -> TrafficSample:
        if not shutil.which("tshark"):
            return TrafficSample(source="file", error="tshark no disponible para leer .pcap")
        result = _run(["tshark", "-r", pcap_file, "-q", "-z", "conv,tcp"], timeout=30)
        return TrafficSample(
            source        = "file",
            raw_output    = result[:3000],
            packets_count = _count_packets(result),
        )

    def _capture_from_container(self, container_id: str, target: str) -> TrafficSample:
        """Captura tráfico dentro del contenedor attacker por 5 segundos."""
        cmd = f"docker exec {container_id} timeout 5 tcpdump -i any -c 100 -n host {target} 2>&1"
        output = _run_shell(cmd, timeout=15)
        return TrafficSample(
            source        = "live",
            raw_output    = output[:3000],
            packets_count = output.count("IP "),
        )

    def _capture_local(self, target: str) -> TrafficSample:
        result = _run(
            ["tshark", "-i", "any", "-c", "50", "-f", f"host {target}", "-q"],
            timeout=15,
        )
        return TrafficSample(
            source        = "live",
            raw_output    = result[:3000],
            packets_count = result.count("->"),
        )


# ═══════════════════════════════════════════════════════════
# DETECTOR DE PROTOCOLOS
# ═══════════════════════════════════════════════════════════

class ProtocolDetector:
    """Detecta protocolos inseguros y patrones sospechosos. Sin LLM."""

    def detect(self, sample: TrafficSample, target: str) -> dict:
        output     = sample.raw_output.lower()
        protocols  = []
        suspicious = []
        cleartext  = []
        timeline   = []

        # Detectar protocolos inseguros por keywords en el output
        for port, (proto, risk) in _INSECURE_PORTS.items():
            if str(port) in output or proto.lower() in output:
                protocols.append({"port": port, "protocol": proto, "risk": risk})

        # Patrones sospechosos
        if "syn" in output and output.count("syn") > 20:
            suspicious.append("Posible escaneo de puertos — muchos SYN detectados")
        if "reset" in output and output.count("reset") > 10:
            suspicious.append("Muchos RST — posible escaneo o rechazo de conexiones")
        if "root" in output and "password" in output:
            cleartext.append("Posibles credenciales root en texto claro")
        if "authorization: basic" in output:
            cleartext.append("HTTP Basic Auth en texto claro detectado")

        return {
            "protocols": protocols,
            "suspicious": suspicious,
            "cleartext": cleartext,
            "timeline": timeline,
        }


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _run(cmd: list[str], timeout: int = 30) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _run_shell(cmd: str, timeout: int = 30) -> str:
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _count_packets(output: str) -> int:
    import re
    match = re.search(r"(\d+) packets", output)
    return int(match.group(1)) if match else output.count("\n")


def _build_prompt(
    target:   str,
    sample:   TrafficSample,
    detected: dict,
    findings: list[dict],
    context:  str,
) -> str:
    traffic_block = (
        f"Fuente: {sample.source}\n"
        f"Paquetes analizados: {sample.packets_count}\n"
        f"Error: {sample.error}" if sample.error else
        f"Fuente: {sample.source} | Paquetes: {sample.packets_count}\n"
        f"Output:\n{sample.raw_output[:1500]}"
    )

    detected_block = "\n".join([
        *[f"  Protocolo inseguro: {p['protocol']} puerto {p['port']} — {p['risk']}"
          for p in detected.get("protocols", [])],
        *[f"  Sospechoso: {s}" for s in detected.get("suspicious", [])],
        *[f"  Texto claro: {c}" for c in detected.get("cleartext", [])],
    ]) or "  Sin patrones detectados automáticamente."

    findings_block = "\n".join(
        f"  [{f.get('severity','?')}] {f.get('title','')}"
        for f in findings[:8]
    ) or "  Sin hallazgos previos de pentest."

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Analiza el tráfico de red capturado y genera hallazgos forenses.

Target: {target}

Tráfico capturado:
{traffic_block}

Patrones detectados automáticamente:
{detected_block}

Hallazgos de pentest para correlacionar:
{findings_block}
{context_block}

Instrucciones:
1. Identifica protocolos inseguros con datos sensibles en texto claro.
2. Detecta patrones de ataque: escaneos, brute force, reverse shells.
3. Correlaciona con los hallazgos de pentest — ¿el tráfico confirma el ataque?
4. Construye un timeline de eventos si hay timestamps disponibles.
5. Clasifica cada hallazgo: CONFIRMADO | PROBABLE | POSIBLE.
6. Si la captura es simulada, basa el análisis en el contexto de la sesión.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "protocols_detected": [], "suspicious_connections": [],
            "cleartext_credentials": [], "timeline": [],
            "pcap_available": False, "tool_used": "simulated",
        },
        "metadata": {"error": reason},
    }
"""
tools/nmap_runner.py
NmapRunner — wrapper determinista sobre nmap.

Ejecuta escaneos nmap como subproceso, parsea el output XML
y retorna estructuras Python limpias listas para que el agente las consuma.

Código 100% determinista — cero LLM.
Requiere: nmap instalado en el sistema o dentro del contenedor Docker.
"""

from __future__ import annotations
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum

# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class PortState(str, Enum):
    OPEN     = "open"
    CLOSED   = "closed"
    FILTERED = "filtered"


@dataclass
class ServiceInfo:
    port:     int
    protocol: str          # "tcp" | "udp"
    state:    PortState
    name:     str = ""     # Nombre del servicio (ej: "http", "ssh")
    product:  str = ""     # Software detectado (ej: "Apache httpd")
    version:  str = ""     # Versión del software
    extra:    str = ""     # Info adicional del banner

    def __str__(self) -> str:
        svc = f"{self.name}" if self.name else "unknown"
        ver = f" {self.product} {self.version}".strip()
        return f"{self.port}/{self.protocol} {self.state.value} {svc}{ver}"


@dataclass
class HostResult:
    ip:       str
    hostname: str = ""
    state:    str = "up"
    os_guess: str = ""
    services: list[ServiceInfo] = field(default_factory=list)

    @property
    def open_ports(self) -> list[ServiceInfo]:
        return [s for s in self.services if s.state == PortState.OPEN]

    @property
    def open_port_numbers(self) -> list[int]:
        return [s.port for s in self.open_ports]


@dataclass
class NmapResult:
    target:    str
    command:   str
    raw_xml:   str
    hosts:     list[HostResult] = field(default_factory=list)
    scan_time: float = 0.0
    error:     str = ""

    @property
    def success(self) -> bool:
        return not self.error and bool(self.hosts)

    def all_open_ports(self) -> list[ServiceInfo]:
        return [svc for host in self.hosts for svc in host.open_ports]

    def to_findings_dict(self) -> list[dict]:
        """
        Convierte servicios encontrados al formato de findings del agente.
        Solo marca como hallazgo los puertos sensibles.
        """
        findings = []
        for svc in self.all_open_ports():
            if svc.port in _SENSITIVE_PORTS:
                meta = _SENSITIVE_PORTS[svc.port]
                findings.append({
                    "title":          f"Puerto {svc.port} abierto — {svc.name or meta['name']}",
                    "severity":       meta["severity"],
                    "description":    meta["description"],
                    "evidence":       str(svc),
                    "recommendation": meta["recommendation"],
                    "cve":            None,
                })
        return findings


# ═══════════════════════════════════════════════════════════
# RUNNER
# ═══════════════════════════════════════════════════════════

class NmapRunner:
    """
    Ejecuta escaneos nmap y parsea los resultados.

    Uso:
        runner = NmapRunner()
        result = runner.scan("192.168.1.1")
        result = runner.scan("192.168.1.0/24", profile="fast")
    """

    # Perfiles de escaneo predefinidos
    PROFILES: dict[str, list[str]] = {
        "fast":    ["-T4", "-F", "--open"],
        "default": ["-T4", "-sV", "-sC", "--open"],
        "full":    ["-T4", "-sV", "-sC", "-O", "-p-", "--open"],
        "stealth": ["-T2", "-sS", "-sV", "--open"],
        "udp":     ["-sU", "-T4", "--top-ports", "100"],
    }

    def __init__(self, timeout: int = 300) -> None:
        self._timeout = timeout
        self._nmap_bin = shutil.which("nmap") or "nmap"

    def is_available(self) -> bool:
        """Verifica si nmap está instalado en el sistema."""
        return shutil.which("nmap") is not None

    def scan(
        self,
        target: str,
        profile: str = "default",
        extra_args: list[str] | None = None,
    ) -> NmapResult:
        """
        Ejecuta un escaneo nmap sobre el target.

        Args:
            target:     IP, hostname o rango CIDR.
            profile:    Perfil de escaneo ("fast", "default", "full", "stealth", "udp").
            extra_args: Argumentos nmap adicionales.

        Returns:
            NmapResult con hosts, servicios y findings.
        """
        if not self.is_available():
            return NmapResult(
                target=target,
                command="",
                raw_xml="",
                error="nmap no está instalado o no está en PATH.",
            )

        args = self.PROFILES.get(profile, self.PROFILES["default"]).copy()
        if extra_args:
            args.extend(extra_args)

        command = [self._nmap_bin, "-oX", "-"] + args + [target]

        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )

            if proc.returncode != 0:
                return NmapResult(
                    target=target,
                    command=" ".join(command),
                    raw_xml="",
                    error=proc.stderr.strip() or f"nmap retornó código {proc.returncode}",
                )

            return self._parse_xml(target, " ".join(command), proc.stdout)

        except subprocess.TimeoutExpired:
            return NmapResult(
                target=target,
                command=" ".join(command),
                raw_xml="",
                error=f"Escaneo excedió el timeout de {self._timeout}s.",
            )
        except Exception as exc:
            return NmapResult(
                target=target,
                command=" ".join(command),
                raw_xml="",
                error=str(exc),
            )

    # ── Parser XML ────────────────────────────────────────────

    def _parse_xml(self, target: str, command: str, xml_output: str) -> NmapResult:
        """Parsea el output XML de nmap a estructuras Python."""
        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError as exc:
            return NmapResult(
                target=target,
                command=command,
                raw_xml=xml_output,
                error=f"Error parseando XML de nmap: {exc}",
            )

        hosts: list[HostResult] = []

        for host_elem in root.findall("host"):
            host = self._parse_host(host_elem)
            if host:
                hosts.append(host)

        elapsed = float(root.get("elapsed", "0") or "0")

        return NmapResult(
            target=target,
            command=command,
            raw_xml=xml_output,
            hosts=hosts,
            scan_time=elapsed,
        )

    @staticmethod
    def _parse_host(elem: ET.Element) -> HostResult | None:
        status = elem.find("status")
        if status is None or status.get("state") != "up":
            return None

        addr_elem = elem.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = elem.find("address")
        ip = addr_elem.get("addr", "") if addr_elem is not None else ""

        hostname = ""
        for hn in elem.findall("hostnames/hostname"):
            if hn.get("type") == "PTR":
                hostname = hn.get("name", "")
                break

        os_guess = ""
        os_match = elem.find("os/osmatch")
        if os_match is not None:
            os_guess = os_match.get("name", "")

        services: list[ServiceInfo] = []
        for port_elem in elem.findall("ports/port"):
            svc = NmapRunner._parse_port(port_elem)
            if svc:
                services.append(svc)

        return HostResult(
            ip=ip,
            hostname=hostname,
            os_guess=os_guess,
            services=services,
        )

    @staticmethod
    def _parse_port(elem: ET.Element) -> ServiceInfo | None:
        state_elem = elem.find("state")
        if state_elem is None:
            return None

        raw_state = state_elem.get("state", "")
        try:
            state = PortState(raw_state)
        except ValueError:
            state = PortState.FILTERED

        svc_elem = elem.find("service")
        return ServiceInfo(
            port=int(elem.get("portid", "0")),
            protocol=elem.get("protocol", "tcp"),
            state=state,
            name=svc_elem.get("name", "")    if svc_elem is not None else "",
            product=svc_elem.get("product", "") if svc_elem is not None else "",
            version=svc_elem.get("version", "") if svc_elem is not None else "",
            extra=svc_elem.get("extrainfo", "") if svc_elem is not None else "",
        )


# ═══════════════════════════════════════════════════════════
# PUERTOS SENSIBLES — severidad y recomendación por defecto
# ═══════════════════════════════════════════════════════════

_SENSITIVE_PORTS: dict[int, dict] = {
    21:   {"name": "FTP",        "severity": "HIGH",     "description": "FTP sin cifrado — credenciales en texto plano.", "recommendation": "Deshabilitar FTP. Usar SFTP o SCP."},
    22:   {"name": "SSH",        "severity": "INFO",     "description": "SSH expuesto. Verificar versión y acceso root.", "recommendation": "Deshabilitar acceso root, usar autenticación por clave."},
    23:   {"name": "Telnet",     "severity": "CRITICAL", "description": "Telnet sin cifrado — credenciales y tráfico expuestos.", "recommendation": "Deshabilitar Telnet inmediatamente. Reemplazar con SSH."},
    25:   {"name": "SMTP",       "severity": "MEDIUM",   "description": "SMTP expuesto — posible open relay o enumeración.", "recommendation": "Restringir relay, habilitar autenticación y TLS."},
    53:   {"name": "DNS",        "severity": "MEDIUM",   "description": "DNS expuesto — verificar zone transfer y recursión.", "recommendation": "Deshabilitar recursión pública y zone transfer no autorizado."},
    80:   {"name": "HTTP",       "severity": "LOW",      "description": "HTTP sin cifrado.", "recommendation": "Forzar HTTPS con redirección 301 y HSTS."},
    110:  {"name": "POP3",       "severity": "MEDIUM",   "description": "POP3 sin cifrado.", "recommendation": "Usar POP3S (puerto 995) o migrar a IMAP sobre TLS."},
    135:  {"name": "RPC",        "severity": "HIGH",     "description": "Microsoft RPC expuesto — vector de ataque frecuente.", "recommendation": "Bloquear en firewall. No exponer a internet."},
    139:  {"name": "NetBIOS",    "severity": "HIGH",     "description": "NetBIOS expuesto — información de red filtrable.", "recommendation": "Deshabilitar NetBIOS over TCP/IP si no es necesario."},
    443:  {"name": "HTTPS",      "severity": "INFO",     "description": "HTTPS expuesto. Verificar certificado y versión TLS.", "recommendation": "Asegurar TLS 1.2+, deshabilitar TLS 1.0/1.1 y SSL."},
    445:  {"name": "SMB",        "severity": "CRITICAL", "description": "SMB expuesto — objetivo común de ransomware (EternalBlue).", "recommendation": "Bloquear en firewall. Aplicar parches MS17-010."},
    1433: {"name": "MSSQL",      "severity": "HIGH",     "description": "SQL Server expuesto directamente.", "recommendation": "Restringir acceso a IPs conocidas. No exponer a internet."},
    3306: {"name": "MySQL",      "severity": "HIGH",     "description": "MySQL expuesto directamente.", "recommendation": "Vincular a 127.0.0.1. Acceso solo vía túnel SSH."},
    3389: {"name": "RDP",        "severity": "HIGH",     "description": "RDP expuesto — objetivo frecuente de fuerza bruta.", "recommendation": "Restringir a VPN. Habilitar NLA y MFA."},
    5432: {"name": "PostgreSQL", "severity": "HIGH",     "description": "PostgreSQL expuesto directamente.", "recommendation": "Vincular a 127.0.0.1. Acceso solo vía túnel SSH."},
    5900: {"name": "VNC",        "severity": "HIGH",     "description": "VNC expuesto — acceso gráfico remoto sin MFA.", "recommendation": "Deshabilitar o restringir a VPN con autenticación fuerte."},
    6379: {"name": "Redis",      "severity": "CRITICAL", "description": "Redis expuesto sin autenticación por defecto.", "recommendation": "Vincular a 127.0.0.1. Configurar requirepass."},
    8080: {"name": "HTTP-Alt",   "severity": "MEDIUM",   "description": "Puerto HTTP alternativo expuesto.", "recommendation": "Verificar si es intencional. Aplicar mismas medidas que HTTP/HTTPS."},
    8443: {"name": "HTTPS-Alt",  "severity": "LOW",      "description": "Puerto HTTPS alternativo expuesto.", "recommendation": "Verificar certificado y versión TLS."},
    9200: {"name": "Elasticsearch", "severity": "CRITICAL", "description": "Elasticsearch expuesto sin autenticación.", "recommendation": "Habilitar X-Pack security. Vincular a red interna."},
    27017:{"name": "MongoDB",    "severity": "CRITICAL", "description": "MongoDB expuesto sin autenticación por defecto.", "recommendation": "Habilitar autenticación. Vincular a 127.0.0.1."},
}
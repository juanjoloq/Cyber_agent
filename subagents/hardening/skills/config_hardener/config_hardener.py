"""
subagents/hardening/skills/config_hardener/config_hardener.py
ConfigHardenerSkill — analiza configuraciones e identifica desviaciones de seguridad.

Flujo:
    run(params)
      ├─ 1. ConfigAnalyzer.analyze()  → checks deterministas por servicio (sin LLM)
      ├─ 2. _build_prompt()           → contexto con hallazgos reales
      └─ 3. LLM.generate_json()       → configuraciones corregidas + comandos exactos
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.hardening.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Severidad por defecto de configuraciones inseguras conocidas
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


@dataclass
class ConfigIssue:
    service:     str
    setting:     str
    current:     str
    recommended: str
    severity:    str
    description: str


class ConfigHardenerSkill:
    """
    Skill de hardening de configuraciones del subagente hardening.

    Combina análisis determinista de configuraciones conocidas
    con LLM para generar los comandos exactos adaptados al entorno.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("hardener")

    async def run(self, params: dict) -> dict:
        """
        Analiza configuraciones de seguridad del target.

        Args:
            params: Dict con:
                - target (str)
                - open_ports (list[dict]): Servicios detectados en recon.
                - os_guess (str): OS detectado.
                - findings (list[dict]): Hallazgos previos para priorizar.
                - context (str)

        Returns:
            Dict con hallazgos de configuración + configs corregidas.
        """
        target     = params.get("target", "")
        open_ports = params.get("open_ports", [])
        os_guess   = params.get("os_guess", "")
        findings   = params.get("findings", [])
        context    = params.get("context", "")

        if not target:
            return _empty_result("No se proporcionó target.")

        # 1. Análisis determinista por servicio
        analyzer = ConfigAnalyzer()
        issues   = analyzer.analyze(open_ports, os_guess)

        # 2. LLM genera configuraciones corregidas con comandos exactos
        prompt = _build_prompt(target, open_ports, os_guess, issues, findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retornó JSON válido."),
        )

        # Agregar hallazgos del analyzer que el LLM pudo omitir
        existing_titles = {f.get("title", "") for f in result.get("findings", [])}
        for issue in issues:
            auto_title = f"{issue.service.upper()}: {issue.setting}"
            if auto_title not in existing_titles:
                result.setdefault("findings", []).append({
                    "title":          auto_title,
                    "severity":       issue.severity,
                    "description":    issue.description,
                    "evidence":       f"{issue.service} config: {issue.setting} = {issue.current}",
                    "recommendation": f"Cambiar {issue.setting} a: {issue.recommended}",
                    "cve":            None,
                })

        services_analyzed = list({p.get("service", "") for p in open_ports if p.get("service")})
        result.setdefault("metadata", {}).update({
            "target":           target,
            "services_analyzed":services_analyzed,
            "os_detected":      os_guess,
            "framework":        "CIS Benchmarks",
        })

        return result


# ═══════════════════════════════════════════════════════════
# ANALYZER DETERMINISTA
# ═══════════════════════════════════════════════════════════

class ConfigAnalyzer:
    """
    Detecta configuraciones inseguras conocidas basándose
    en los servicios y puertos detectados. Sin LLM.
    """

    def analyze(
        self,
        open_ports: list[dict],
        os_guess:   str,
    ) -> list[ConfigIssue]:
        issues: list[ConfigIssue] = []
        port_numbers = {p.get("port", 0) for p in open_ports}
        services     = {p.get("service", "").lower() for p in open_ports}

        if 22 in port_numbers or "ssh" in services:
            issues.extend(self._check_ssh())
        if 80 in port_numbers or 443 in port_numbers or "http" in services:
            issues.extend(self._check_http())
        if 3306 in port_numbers or "mysql" in services:
            issues.extend(self._check_mysql())
        if 6379 in port_numbers or "redis" in services:
            issues.extend(self._check_redis())
        if 5432 in port_numbers or "postgresql" in services:
            issues.extend(self._check_postgresql())
        if 21 in port_numbers or "ftp" in services:
            issues.extend(self._check_ftp())

        return issues

    def _check_ssh(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("ssh", "PermitRootLogin",        "yes",    "no",                  "HIGH",   "Login directo como root via SSH."),
            ConfigIssue("ssh", "PasswordAuthentication", "yes",    "no",                  "HIGH",   "Autenticación por contraseña — vulnerable a fuerza bruta."),
            ConfigIssue("ssh", "Protocol",               "1,2",    "2",                   "CRITICAL","SSH Protocol 1 tiene vulnerabilidades conocidas."),
            ConfigIssue("ssh", "MaxAuthTries",           "6",      "3",                   "MEDIUM", "Demasiados intentos de autenticación permitidos."),
            ConfigIssue("ssh", "LoginGraceTime",         "120",    "30",                  "LOW",    "Ventana de login muy amplia."),
            ConfigIssue("ssh", "X11Forwarding",          "yes",    "no",                  "LOW",    "X11 forwarding innecesario en servidores."),
            ConfigIssue("ssh", "AllowTcpForwarding",     "yes",    "no",                  "MEDIUM", "TCP forwarding puede usarse para pivoting."),
            ConfigIssue("ssh", "PermitEmptyPasswords",   "yes",    "no",                  "CRITICAL","Permite login sin contraseña."),
        ]

    def _check_http(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("http", "ServerTokens",     "Full",  "Prod",       "LOW",    "Header Server expone versión exacta del servidor web."),
            ConfigIssue("http", "ServerSignature",  "On",    "Off",        "LOW",    "Firma del servidor expone información en páginas de error."),
            ConfigIssue("http", "Options Indexes",  "On",    "Off",        "MEDIUM", "Directory listing habilitado — expone estructura de archivos."),
            ConfigIssue("http", "HSTS",             "absent","max-age=31536000; includeSubDomains", "HIGH", "HTTP Strict Transport Security no configurado."),
        ]

    def _check_mysql(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("mysql", "bind-address",       "0.0.0.0", "127.0.0.1",  "CRITICAL","MySQL accesible desde cualquier IP."),
            ConfigIssue("mysql", "local-infile",        "1",       "0",          "MEDIUM",  "LOAD DATA LOCAL INFILE habilitado — riesgo de lectura de archivos."),
            ConfigIssue("mysql", "skip-name-resolve",   "absent",  "1",          "LOW",     "Sin skip-name-resolve puede haber bypass de permisos por DNS."),
        ]

    def _check_redis(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("redis", "bind",             "0.0.0.0", "127.0.0.1",  "CRITICAL","Redis accesible desde cualquier IP sin autenticación."),
            ConfigIssue("redis", "protected-mode",   "no",      "yes",        "CRITICAL","Modo protegido deshabilitado."),
            ConfigIssue("redis", "requirepass",      "absent",  "<password>", "CRITICAL","Redis sin contraseña."),
            ConfigIssue("redis", "rename-command",   "absent",  "FLUSHALL \"\"","HIGH",  "Comando FLUSHALL no deshabilitado."),
        ]

    def _check_postgresql(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("postgresql", "listen_addresses", "*",    "localhost",  "HIGH",   "PostgreSQL escucha en todas las interfaces."),
            ConfigIssue("postgresql", "ssl",              "off",  "on",         "HIGH",   "Conexiones PostgreSQL sin cifrado TLS."),
            ConfigIssue("postgresql", "log_connections",  "off",  "on",         "MEDIUM", "Sin logging de conexiones — dificulta auditoría."),
        ]

    def _check_ftp(self) -> list[ConfigIssue]:
        return [
            ConfigIssue("ftp", "anonymous_enable", "YES", "NO",     "HIGH",   "Acceso FTP anónimo habilitado."),
            ConfigIssue("ftp", "ssl_enable",       "NO",  "YES",    "HIGH",   "FTP sin cifrado TLS — credenciales en texto plano."),
            ConfigIssue("ftp", "write_enable",     "YES", "NO",     "MEDIUM", "Escritura FTP habilitada globalmente."),
        ]


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_prompt(
    target:     str,
    open_ports: list[dict],
    os_guess:   str,
    issues:     list[ConfigIssue],
    findings:   list[dict],
    context:    str,
) -> str:
    services_block = "\n".join(
        f"  - Puerto {p.get('port','?')}: {p.get('service','')} {p.get('product','')} {p.get('version','')}".strip()
        for p in open_ports[:15]
    ) or "  Sin servicios detectados."

    issues_block = "\n".join(
        f"  [{i.severity}] {i.service.upper()}: {i.setting} = '{i.current}' → recomendado: '{i.recommended}'"
        for i in issues
    ) or "  Sin configuraciones inseguras detectadas automáticamente."

    findings_block = "\n".join(
        f"  [{f.get('severity','?')}] {f.get('title','')}"
        for f in findings[:10]
    ) or "  Sin hallazgos previos."

    context_block = f"\nContexto de sesión:\n{context}" if context else ""

    return f"""
Genera configuraciones de hardening para el target analizado.

Target : {target}
OS     : {os_guess or "desconocido"}

Servicios detectados:
{services_block}

Configuraciones inseguras identificadas automáticamente:
{issues_block}

Hallazgos previos de la sesión:
{findings_block}
{context_block}

Instrucciones:
1. Para cada configuración insegura genera el cambio exacto con comando copy-paste.
2. Adapta los comandos al OS detectado: {os_guess or "usa Ubuntu/Debian como default"}.
3. Para cada cambio incluye el bloque de configuración completo a reemplazar.
4. El campo verification debe ser un comando que confirme el cambio aplicado.
5. Prioriza quick wins (sin downtime) antes que cambios que requieren reinicio.
6. Si detectas servicios innecesarios expuestos, incluye el comando para deshabilitarlos.

Genera el JSON siguiendo exactamente el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "configs_analyzed":         [],
            "hardened_configs":         [],
            "estimated_effort_minutes": 0,
        },
        "metadata": {"error": reason},
    }
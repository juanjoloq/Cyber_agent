"""
subagents/forensics/skills/log_parser/log_parser.py
LogParserSkill — analiza logs del sistema buscando IoCs.

Flujo:
    run(params)
      ├─ 1. LogCollector.collect()   → obtiene logs del contenedor o archivo
      ├─ 2. IoCDetector.detect()     → patrones deterministas sin LLM
      ├─ 3. _build_prompt()          → contexto con logs reales + pentest
      └─ 4. LLM.generate_json()      → hallazgos, timeline, correlación
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.forensics.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Logs a recolectar desde el contenedor target
_TARGET_LOGS = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/apache2/access.log",
    "/var/log/apache2/error.log",
]

# Patrones IoC con severidad
_IOC_PATTERNS: list[dict] = [
    {"pattern": r"Failed password for root",          "severity": "HIGH",     "title": "Brute force SSH sobre root"},
    {"pattern": r"Failed password for",               "severity": "MEDIUM",   "title": "Intento de autenticacion SSH fallido"},
    {"pattern": r"Accepted password for root",        "severity": "CRITICAL", "title": "Login SSH root exitoso"},
    {"pattern": r"Accepted password for",             "severity": "HIGH",     "title": "Login SSH exitoso con contrasena"},
    {"pattern": r"sudo:.*COMMAND=",                   "severity": "HIGH",     "title": "Comando ejecutado con sudo"},
    {"pattern": r"UNION.{0,20}SELECT",                "severity": "HIGH",     "title": "Posible SQL injection en logs web"},
    {"pattern": r"\.\./\.\./",                        "severity": "HIGH",     "title": "Path traversal detectado en logs web"},
    {"pattern": r"(wget|curl)\s+http",                "severity": "CRITICAL", "title": "Descarga de recurso externo post-acceso"},
    {"pattern": r"useradd|usermod",                   "severity": "CRITICAL", "title": "Modificacion de usuarios del sistema"},
    {"pattern": r"crontab",                           "severity": "HIGH",     "title": "Actividad en crontab — posible persistencia"},
    {"pattern": r"/etc/passwd|/etc/shadow",           "severity": "HIGH",     "title": "Acceso a archivos de credenciales del sistema"},
]


@dataclass
class LogSample:
    source:        str           # "container" | "file" | "simulated"
    logs:          dict[str, str] = field(default_factory=dict)  # {log_path: contenido}
    total_lines:   int = 0
    error:         str = ""


@dataclass
class IoCMatch:
    pattern_title: str
    severity:      str
    line:          str
    log_file:      str
    count:         int = 1


class LogParserSkill:
    """Skill de análisis de logs del subagente forensics."""

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("forensic_analyst")

    async def run(self, params: dict) -> dict:
        """
        Analiza logs del sistema en busca de IoCs.

        Args:
            params: Dict con:
                - target (str)
                - container_name (str): Nombre del contenedor target Docker.
                - log_file (str): Ruta a archivo de log (opcional).
                - findings (list[dict]): Hallazgos de pentest para correlacionar.
                - context (str)

        Returns:
            Dict con IoCs encontrados, conteos y timeline.
        """
        target         = params.get("target", "")
        container_name = params.get("container_name", "cyberagent_target")
        log_file       = params.get("log_file", "")
        findings       = params.get("findings", [])
        context        = params.get("context", "")

        # 1. Recolectar logs
        collector = LogCollector()
        sample    = collector.collect(container_name, log_file)

        # 2. Detectar IoCs con patrones deterministas
        detector = IoCDetector()
        matches  = detector.detect(sample)

        # 3. LLM analiza en profundidad y correlaciona
        prompt = _build_prompt(target, sample, matches, findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _state_to_result(target, matches),
        )

        # Estadísticas deterministas
        failed  = sum(1 for m in matches if "failed" in m.pattern_title.lower())
        success = sum(1 for m in matches if "exitoso" in m.pattern_title.lower() or "accepted" in m.pattern_title.lower())

        result.setdefault("output", {}).update({
            "logs_analyzed":       list(sample.logs.keys()),
            "failed_logins":       failed,
            "successful_logins":   success,
            "suspicious_commands": [m.line[:100] for m in matches if m.severity == "CRITICAL"],
            "ioc_found":           [m.pattern_title for m in matches],
            "timeline":            _build_timeline(matches),
        })
        result.setdefault("metadata", {}).update({
            "target":         target,
            "log_source":     sample.source,
            "lines_analyzed": sample.total_lines,
        })

        return result


# ───────────────────────────────────────────────────────────
# RECOLECTOR
# ───────────────────────────────────────────────────────────

class LogCollector:
    def collect(self, container_name: str, log_file: str) -> LogSample:
        # Opcion 1: archivo de log específico
        if log_file and Path(log_file).exists():
            content = Path(log_file).read_text(encoding="utf-8", errors="ignore")
            return LogSample(
                source      = "file",
                logs        = {log_file: content[:5000]},
                total_lines = len(content.splitlines()),
            )

        # Opcion 2: logs del contenedor Docker target
        if container_name:
            logs = self._read_from_container(container_name)
            if logs:
                total = sum(len(v.splitlines()) for v in logs.values())
                return LogSample(source="container", logs=logs, total_lines=total)

        return LogSample(source="simulated", error="Sin acceso a logs reales.")

    def _read_from_container(self, container_name: str) -> dict[str, str]:
        logs: dict[str, str] = {}

        # Logs del contenedor (stdout/stderr)
        result = _run(["docker", "logs", "--tail", "200", container_name], timeout=10)
        if result:
            logs["docker_stdout"] = result[:2000]

        # Logs del sistema dentro del contenedor
        for log_path in _TARGET_LOGS:
            out = _run(
                ["docker", "exec", container_name, "tail", "-n", "100", log_path],
                timeout=5,
            )
            if out and "No such file" not in out:
                logs[log_path] = out[:1000]

        return logs


# ───────────────────────────────────────────────────────────
# DETECTOR DE IoC
# ───────────────────────────────────────────────────────────

class IoCDetector:
    def detect(self, sample: LogSample) -> list[IoCMatch]:
        matches: list[IoCMatch] = []
        seen: dict[str, int] = {}

        for log_file, content in sample.logs.items():
            for line in content.splitlines():
                for pattern_def in _IOC_PATTERNS:
                    if re.search(pattern_def["pattern"], line, re.IGNORECASE):
                        key = pattern_def["title"]
                        if key in seen:
                            seen[key] += 1
                            # Actualizar count del match existente
                            for m in matches:
                                if m.pattern_title == key:
                                    m.count += 1
                                    break
                        else:
                            seen[key] = 1
                            matches.append(IoCMatch(
                                pattern_title = key,
                                severity      = pattern_def["severity"],
                                line          = line.strip()[:200],
                                log_file      = log_file,
                            ))
        return matches


# ───────────────────────────────────────────────────────────
# HELPERS
# ───────────────────────────────────────────────────────────

def _run(cmd: list[str], timeout: int = 10) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _build_timeline(matches: list[IoCMatch]) -> list[dict]:
    """Construye un timeline básico desde los matches encontrados."""
    return [
        {"event": m.pattern_title, "severity": m.severity,
         "evidence": m.line[:100], "source": m.log_file}
        for m in matches
    ]


def _state_to_result(target: str, matches: list[IoCMatch]) -> dict:
    findings = []
    for m in matches:
        findings.append({
            "title":          f"{m.pattern_title} (x{m.count})",
            "severity":       m.severity,
            "description":    f"Patrón IoC detectado en {m.log_file}.",
            "evidence":       m.line,
            "recommendation": "Revisar logs completos y aplicar medidas de contención.",
            "cve":            None,
        })
    return {"findings": findings, "output": {}, "metadata": {}}


def _build_prompt(
    target:   str,
    sample:   LogSample,
    matches:  list[IoCMatch],
    findings: list[dict],
    context:  str,
) -> str:
    logs_block = ""
    for log_file, content in list(sample.logs.items())[:3]:
        logs_block += f"\n--- {log_file} ---\n{content[:800]}\n"

    matches_block = "\n".join(
        f"  [{m.severity}] {m.pattern_title} (x{m.count}) — {m.line[:100]}"
        for m in matches
    ) or "  Sin IoCs detectados automáticamente."

    pentest_block = "\n".join(
        f"  [{f.get('severity','?')}] {f.get('title','')}"
        for f in findings[:6]
    ) or "  Sin hallazgos de pentest."

    context_block = f"\nContexto:\n{context}" if context else ""
    error_block   = f"\nError: {sample.error}" if sample.error else ""

    return f"""
Analiza los logs del sistema y genera hallazgos forenses detallados.

Target: {target}
Fuente de logs: {sample.source} ({sample.total_lines} líneas analizadas)
{error_block}

Logs recopilados:
{logs_block or "  Sin logs reales disponibles — usar contexto de la sesión."}

IoCs detectados automáticamente:
{matches_block}

Hallazgos de pentest para correlacionar:
{pentest_block}
{context_block}

Instrucciones:
1. Para cada IoC, determina si es un indicador CONFIRMADO, PROBABLE o POSIBLE.
2. Correlaciona con los hallazgos de pentest:
   - Si brute_force encontró credenciales débiles, busca en auth.log los intentos.
   - Si exploit obtuvo acceso root, busca comandos ejecutados post-acceso.
3. Construye un timeline ordenado de eventos cuando haya timestamps.
4. Cuenta y agrupa: N intentos fallidos desde la misma IP es más grave que 1.
5. Incluye siempre la línea exacta del log como evidencia.
6. Si los logs son simulados, basa el análisis en los hallazgos de pentest.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "logs_analyzed": [], "failed_logins": 0, "successful_logins": 0,
            "suspicious_commands": [], "ioc_found": [], "timeline": [],
        },
        "metadata": {"error": reason},
    }

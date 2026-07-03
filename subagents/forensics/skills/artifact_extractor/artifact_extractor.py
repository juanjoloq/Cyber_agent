"""
subagents/forensics/skills/artifact_extractor/artifact_extractor.py
ArtifactExtractorSkill -- extrae artefactos forenses del sistema target.

Flujo:
    run(params)
      |-- 1. ArtifactCollector.collect()  --> comandos forenses en contenedor
      |-- 2. SuspicionClassifier.classify() --> clasifica hallazgos
      |-- 3. _build_prompt()              --> contexto con artefactos reales
      `-- 4. LLM.generate_json()          --> analisis de impacto + persistencia
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.forensics.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Binarios SUID estandar esperados en Debian/Ubuntu -- no reportar estos
_STANDARD_SUID = {
    "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su",
    "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/newgrp",
    "/usr/bin/gpasswd", "/usr/bin/chsh", "/usr/bin/chfn",
    "/bin/ping", "/bin/mount", "/bin/su",
}

# Comandos forenses a ejecutar en el contenedor
_FORENSIC_COMMANDS: list[dict] = [
    {"name": "users",        "cmd": "cat /etc/passwd | grep -v nologin | grep -v false"},
    {"name": "suid_files",   "cmd": "find / -perm -4000 -type f 2>/dev/null | head -20"},
    {"name": "tmp_files",    "cmd": "find /tmp /dev/shm -type f 2>/dev/null"},
    {"name": "crontabs",     "cmd": "crontab -l 2>/dev/null; ls /etc/cron.d/ 2>/dev/null; cat /etc/crontab 2>/dev/null"},
    {"name": "ssh_keys",     "cmd": "find /root/.ssh /home -name authorized_keys 2>/dev/null -exec cat {} \\;"},
    {"name": "connections",  "cmd": "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null"},
    {"name": "recent_files", "cmd": "find /etc /var /tmp -newer /etc/passwd -type f 2>/dev/null | head -20"},
    {"name": "root_procs",   "cmd": "ps aux 2>/dev/null | grep root | grep -v \\["},
]


@dataclass
class Artifact:
    name:     str
    content:  str
    command:  str


@dataclass
class SuspiciousItem:
    category:    str
    description: str
    severity:    str
    evidence:    str


class ArtifactExtractorSkill:
    """Skill de extraccion de artefactos forenses del subagente forensics."""

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("forensic_analyst")

    async def run(self, params: dict) -> dict:
        """
        Extrae y analiza artefactos forenses del target.

        Args:
            params: Dict con:
                - target (str)
                - container_name (str): Contenedor Docker target.
                - findings (list[dict]): Hallazgos de exploit para correlacion.
                - context (str)

        Returns:
            Dict con artefactos sospechosos, mecanismos de persistencia y metadata.
        """
        target         = params.get("target", "")
        container_name = params.get("container_name", "cyberagent_target")
        findings       = params.get("findings", [])
        context        = params.get("context", "")

        # 1. Recolectar artefactos del contenedor
        collector = ArtifactCollector()
        artifacts = collector.collect(container_name)

        # 2. Clasificar hallazgos sospechosos
        classifier = SuspicionClassifier()
        suspicious = classifier.classify(artifacts)

        # 3. LLM analiza y genera hallazgos completos
        prompt = _build_prompt(target, artifacts, suspicious, findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _state_to_result(suspicious),
        )

        # 4. Enriquecer output con datos reales
        persistence = [s for s in suspicious if s.category == "persistence"]
        susp_files  = [s for s in suspicious if s.category == "file"]
        susp_procs  = [s for s in suspicious if s.category == "process"]

        result.setdefault("output", {}).update({
            "persistence_mechanisms": [s.evidence for s in persistence],
            "suspicious_files":       [s.evidence for s in susp_files],
            "suspicious_processes":   [s.evidence for s in susp_procs],
            "open_connections":       _extract_connections(artifacts),
            "users_found":            _extract_users(artifacts),
            "artifacts_extracted":    len(artifacts),
        })
        result.setdefault("metadata", {}).update({
            "target":       target,
            "source":       "container" if artifacts else "simulated",
            "commands_run": [a.name for a in artifacts],
        })

        return result


# =========================================================
# RECOLECTOR DE ARTEFACTOS
# =========================================================

class ArtifactCollector:
    """Ejecuta comandos forenses en el contenedor target. Sin LLM."""

    def collect(self, container_name: str) -> list[Artifact]:
        if not container_name:
            return []

        # Verificar que el contenedor existe
        check = _run(["docker", "inspect", container_name], timeout=5)
        if not check:
            return []

        artifacts: list[Artifact] = []
        for cmd_def in _FORENSIC_COMMANDS:
            output = _run(
                ["docker", "exec", container_name, "sh", "-c", cmd_def["cmd"]],
                timeout=10,
            )
            if output and "No such file" not in output and "permission denied" not in output.lower():
                artifacts.append(Artifact(
                    name    = cmd_def["name"],
                    content = output[:1000],
                    command = cmd_def["cmd"],
                ))

        return artifacts


# =========================================================
# CLASIFICADOR DE SOSPECHAS
# =========================================================

class SuspicionClassifier:
    """Clasifica artefactos como sospechosos. Sin LLM."""

    def classify(self, artifacts: list[Artifact]) -> list[SuspiciousItem]:
        suspicious: list[SuspiciousItem] = []
        artifact_map = {a.name: a.content for a in artifacts}

        # SUID no estandar
        suid = artifact_map.get("suid_files", "")
        for line in suid.splitlines():
            path = line.strip()
            if path and path not in _STANDARD_SUID:
                suspicious.append(SuspiciousItem(
                    category    = "file",
                    description = f"Binario SUID no estandar: {path}",
                    severity    = "HIGH",
                    evidence    = f"SUID bit en {path}",
                ))

        # Archivos en /tmp o /dev/shm
        tmp = artifact_map.get("tmp_files", "")
        for line in tmp.splitlines():
            path = line.strip()
            if path:
                suspicious.append(SuspiciousItem(
                    category    = "file",
                    description = f"Archivo en directorio temporal: {path}",
                    severity    = "HIGH",
                    evidence    = f"Archivo encontrado en: {path}",
                ))

        # SSH keys en root
        ssh_keys = artifact_map.get("ssh_keys", "")
        if ssh_keys and "ssh-" in ssh_keys:
            suspicious.append(SuspiciousItem(
                category    = "persistence",
                description = "SSH authorized_keys con contenido detectado",
                severity    = "CRITICAL",
                evidence    = ssh_keys[:200],
            ))

        # Crontabs no vacios
        cron = artifact_map.get("crontabs", "")
        if cron and len(cron.strip()) > 10:
            suspicious.append(SuspiciousItem(
                category    = "persistence",
                description = "Crontab con entradas detectadas",
                severity    = "HIGH",
                evidence    = cron[:200],
            ))

        # Archivos modificados recientemente
        recent = artifact_map.get("recent_files", "")
        recent_list = [l.strip() for l in recent.splitlines() if l.strip()]
        if len(recent_list) > 5:
            suspicious.append(SuspiciousItem(
                category    = "file",
                description = f"{len(recent_list)} archivos modificados recientemente",
                severity    = "MEDIUM",
                evidence    = "\n".join(recent_list[:5]),
            ))

        return suspicious


# =========================================================
# HELPERS
# =========================================================

def _run(cmd: list[str], timeout: int = 10) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _extract_connections(artifacts: list[Artifact]) -> list[str]:
    for a in artifacts:
        if a.name == "connections":
            return [l.strip() for l in a.content.splitlines() if "LISTEN" in l]
    return []


def _extract_users(artifacts: list[Artifact]) -> list[str]:
    for a in artifacts:
        if a.name == "users":
            return [l.split(":")[0] for l in a.content.splitlines() if ":" in l]
    return []


def _state_to_result(suspicious: list[SuspiciousItem]) -> dict:
    findings = [
        {
            "title":          s.description,
            "severity":       s.severity,
            "description":    f"Categoria: {s.category}",
            "evidence":       s.evidence[:200],
            "recommendation": "Revisar y eliminar si no es legitimo.",
            "cve":            None,
        }
        for s in suspicious
    ]
    return {"findings": findings, "output": {}, "metadata": {}}


def _build_prompt(
    target:    str,
    artifacts: list[Artifact],
    suspicious:list[SuspiciousItem],
    findings:  list[dict],
    context:   str,
) -> str:
    artifacts_block = ""
    for a in artifacts[:6]:
        artifacts_block += f"\n--- {a.name} ({a.command}) ---\n{a.content[:400]}\n"

    suspicious_block = "\n".join(
        f"  [{s.severity}] [{s.category}] {s.description}"
        for s in suspicious
    ) or "  Sin artefactos sospechosos detectados automaticamente."

    findings_block = "\n".join(
        f"  [{f.get('severity','?')}] {f.get('title','')}"
        for f in findings[:6]
    ) or "  Sin hallazgos de pentest."

    context_block = f"\nContexto:\n{context}" if context else ""
    source = "contenedor Docker" if artifacts else "simulado (sin acceso al sistema)"

    return f"""
Analiza los artefactos forenses extraidos del sistema y genera hallazgos.

Target: {target}
Fuente: {source} ({len(artifacts)} comandos ejecutados)

Artefactos recolectados:
{artifacts_block or "  Sin artefactos disponibles -- usar contexto de la sesion."}

Hallazgos sospechosos detectados automaticamente:
{suspicious_block}

Hallazgos de pentest para correlacionar:
{findings_block}
{context_block}

Instrucciones:
1. Identifica mecanismos de persistencia: crontabs, authorized_keys, servicios.
2. Evalua los archivos en /tmp y /dev/shm -- son comunes en post-explotacion.
3. Binarios SUID no estandar son candidatos a privilege escalation.
4. Correlaciona con exploit: si se obtuvo acceso root, que hizo el atacante?
5. Usuarios con shell activa inesperada pueden ser backdoors.
6. Si el origen es simulado, basa el analisis en los hallazgos de exploit.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "persistence_mechanisms": [], "suspicious_files": [],
            "suspicious_processes": [], "open_connections": [],
            "users_found": [], "artifacts_extracted": 0,
        },
        "metadata": {"error": reason},
    }

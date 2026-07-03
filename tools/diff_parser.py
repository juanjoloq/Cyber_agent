"""
tools/diff_parser.py
DiffParser — parsea diffs unificados y detecta cambios relevantes de seguridad.

Responsabilidades:
  - Parsear output de `git diff`, `diff -u` o cualquier diff unificado.
  - Clasificar cambios por tipo: adición, eliminación, modificación.
  - Detectar cambios que impactan la seguridad (credenciales, permisos, configs).
  - Generar un resumen estructurado para que el agente lo analice.

Código 100% determinista — cero LLM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class ChangeType(str, Enum):
    ADDED    = "added"
    REMOVED  = "removed"
    MODIFIED = "modified"
    RENAMED  = "renamed"


class SecurityImpact(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    NONE     = "NONE"


@dataclass
class DiffLine:
    number:   int
    content:  str
    kind:     str   # "+" | "-" | " " (contexto)


@dataclass
class DiffHunk:
    """Bloque de cambios dentro de un archivo."""
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines:     list[DiffLine] = field(default_factory=list)

    @property
    def added_lines(self) -> list[DiffLine]:
        return [l for l in self.lines if l.kind == "+"]

    @property
    def removed_lines(self) -> list[DiffLine]:
        return [l for l in self.lines if l.kind == "-"]


@dataclass
class FileDiff:
    """Diff de un archivo individual."""
    path:            str
    change_type:     ChangeType
    hunks:           list[DiffHunk] = field(default_factory=list)
    security_impact: SecurityImpact = SecurityImpact.NONE
    security_notes:  list[str]      = field(default_factory=list)

    @property
    def lines_added(self) -> int:
        return sum(len(h.added_lines) for h in self.hunks)

    @property
    def lines_removed(self) -> int:
        return sum(len(h.removed_lines) for h in self.hunks)

    @property
    def all_added_content(self) -> list[str]:
        return [l.content for h in self.hunks for l in h.added_lines]

    @property
    def all_removed_content(self) -> list[str]:
        return [l.content for h in self.hunks for l in h.removed_lines]


@dataclass
class ParsedDiff:
    """Resultado completo del parsing de un diff."""
    files:             list[FileDiff] = field(default_factory=list)
    total_added:       int = 0
    total_removed:     int = 0
    security_findings: list[dict]  = field(default_factory=list)

    @property
    def files_with_security_impact(self) -> list[FileDiff]:
        return [f for f in self.files if f.security_impact != SecurityImpact.NONE]

    @property
    def has_critical_changes(self) -> bool:
        return any(f.security_impact == SecurityImpact.CRITICAL for f in self.files)


# ═══════════════════════════════════════════════════════════
# PARSER
# ═══════════════════════════════════════════════════════════

class DiffParser:
    """
    Parsea diffs unificados y detecta cambios de seguridad relevantes.

    Uso:
        parser = DiffParser()

        # Desde string
        result = parser.parse(diff_string)

        # Desde archivo
        result = parser.parse_file(Path("changes.diff"))

        # Desde output de git
        result = parser.parse_git_diff("git diff HEAD~1")
    """

    def parse(self, diff_text: str) -> ParsedDiff:
        """
        Parsea un diff unificado completo.

        Args:
            diff_text: Contenido del diff como string.

        Returns:
            ParsedDiff con archivos y análisis de seguridad.
        """
        files   = self._parse_files(diff_text)
        total_a = sum(f.lines_added   for f in files)
        total_r = sum(f.lines_removed for f in files)

        for file_diff in files:
            self._analyze_security(file_diff)

        security_findings = self._build_security_findings(files)

        return ParsedDiff(
            files=files,
            total_added=total_a,
            total_removed=total_r,
            security_findings=security_findings,
        )

    def parse_file(self, path: Path) -> ParsedDiff:
        """Parsea un archivo .diff o .patch desde disco."""
        if not path.exists():
            raise FileNotFoundError(f"Archivo diff no encontrado: {path}")
        return self.parse(path.read_text(encoding="utf-8"))

    def parse_git_diff(self, command: str = "git diff HEAD") -> ParsedDiff:
        """
        Ejecuta un comando git diff y parsea su output.

        Args:
            command: Comando git diff a ejecutar.

        Returns:
            ParsedDiff del resultado.
        """
        import subprocess
        try:
            proc = subprocess.run(
                command.split(),
                capture_output=True,
                text=True,
                timeout=30,
            )
            return self.parse(proc.stdout)
        except Exception as exc:
            return ParsedDiff(
                security_findings=[{
                    "title": "Error ejecutando git diff",
                    "severity": "INFO",
                    "description": str(exc),
                    "evidence": command,
                    "recommendation": "Verificar que el directorio es un repositorio git.",
                    "cve": None,
                }]
            )

    # ── Parser interno ────────────────────────────────────────

    def _parse_files(self, text: str) -> list[FileDiff]:
        files: list[FileDiff] = []
        # Separar bloques por "diff --git" o "--- a/"
        blocks = re.split(r"(?=^diff --git |^--- )", text, flags=re.MULTILINE)

        for block in blocks:
            if not block.strip():
                continue
            file_diff = self._parse_file_block(block)
            if file_diff:
                files.append(file_diff)

        return files

    def _parse_file_block(self, block: str) -> FileDiff | None:
        lines  = block.splitlines()
        path   = ""
        change = ChangeType.MODIFIED
        hunks: list[DiffHunk] = []

        for i, line in enumerate(lines):
            # Detectar path del archivo
            if line.startswith("--- a/"):
                path = line[6:]
            elif line.startswith("+++ b/"):
                if not path:
                    path = line[6:]
            elif line.startswith("diff --git"):
                match = re.search(r"b/(.+)$", line)
                if match:
                    path = match.group(1)
            # Detectar tipo de cambio
            elif line.startswith("new file"):
                change = ChangeType.ADDED
            elif line.startswith("deleted file"):
                change = ChangeType.REMOVED
            elif line.startswith("rename"):
                change = ChangeType.RENAMED
            # Parsear hunks
            elif line.startswith("@@"):
                hunk = self._parse_hunk(lines[i:])
                if hunk:
                    hunks.append(hunk)

        if not path and not hunks:
            return None

        return FileDiff(path=path or "unknown", change_type=change, hunks=hunks)

    @staticmethod
    def _parse_hunk(lines: list[str]) -> DiffHunk | None:
        if not lines or not lines[0].startswith("@@"):
            return None

        match = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[0])
        if not match:
            return None

        old_start = int(match.group(1))
        old_count = int(match.group(2) or "1")
        new_start = int(match.group(3))
        new_count = int(match.group(4) or "1")

        hunk_lines: list[DiffLine] = []
        line_num = new_start

        for line in lines[1:]:
            if line.startswith("@@"):
                break
            if line.startswith("+"):
                hunk_lines.append(DiffLine(line_num, line[1:], "+"))
                line_num += 1
            elif line.startswith("-"):
                hunk_lines.append(DiffLine(old_start, line[1:], "-"))
            else:
                hunk_lines.append(DiffLine(line_num, line[1:] if line else "", " "))
                line_num += 1

        return DiffHunk(old_start, old_count, new_start, new_count, hunk_lines)

    # ── Análisis de seguridad ─────────────────────────────────

    def _analyze_security(self, file_diff: FileDiff) -> None:
        """
        Analiza un FileDiff en busca de cambios con impacto en seguridad.
        Modifica file_diff.security_impact y file_diff.security_notes in-place.
        """
        path_lower = file_diff.path.lower()
        all_added  = " ".join(file_diff.all_added_content).lower()
        all_removed= " ".join(file_diff.all_removed_content).lower()

        # Verificar cada regla
        for rule in _SECURITY_RULES:
            triggered = False

            # Regla sobre path del archivo
            if rule.get("path_pattern") and re.search(
                rule["path_pattern"], path_lower
            ):
                triggered = True

            # Regla sobre contenido agregado
            if rule.get("content_pattern") and re.search(
                rule["content_pattern"], all_added, re.IGNORECASE
            ):
                triggered = True

            # Regla sobre contenido eliminado (puede ser positivo — se quitó algo inseguro)
            if rule.get("removed_pattern") and re.search(
                rule["removed_pattern"], all_removed, re.IGNORECASE
            ):
                triggered = True

            if triggered:
                impact = SecurityImpact(rule["impact"])
                # Escalar el impacto si el nuevo es mayor
                if _IMPACT_ORDER.index(impact) < _IMPACT_ORDER.index(file_diff.security_impact):
                    file_diff.security_impact = impact
                file_diff.security_notes.append(rule["note"])

    def _build_security_findings(self, files: list[FileDiff]) -> list[dict]:
        findings = []
        for f in files:
            if f.security_impact == SecurityImpact.NONE:
                continue
            findings.append({
                "title":          f"Cambio de seguridad en {Path(f.path).name}",
                "severity":       f.security_impact.value,
                "description":    f"El archivo '{f.path}' contiene cambios con impacto en seguridad.",
                "evidence":       f"+{f.lines_added} / -{f.lines_removed} líneas. " +
                                  " | ".join(f.security_notes),
                "recommendation": "Revisar manualmente los cambios antes de hacer merge.",
                "cve":            None,
            })
        return findings


# ═══════════════════════════════════════════════════════════
# REGLAS DE SEGURIDAD
# ═══════════════════════════════════════════════════════════

_IMPACT_ORDER = [
    SecurityImpact.CRITICAL,
    SecurityImpact.HIGH,
    SecurityImpact.MEDIUM,
    SecurityImpact.LOW,
    SecurityImpact.NONE,
]

_SECURITY_RULES: list[dict] = [
    {
        "path_pattern":    r"\.(env|pem|key|p12|pfx|crt|cer)$",
        "content_pattern": None,
        "removed_pattern": None,
        "impact":          "CRITICAL",
        "note":            "Archivo sensible modificado (.env, certificado, clave privada).",
    },
    {
        "path_pattern":    None,
        "content_pattern": r"(password|passwd|secret|api_key|token|private_key)\s*=\s*['\"][^'\"]{4,}",
        "removed_pattern": None,
        "impact":          "CRITICAL",
        "note":            "Posible credencial hardcodeada agregada.",
    },
    {
        "path_pattern":    r"(sudoers|passwd|shadow|sshd_config|nginx\.conf|apache2?\.conf)",
        "content_pattern": None,
        "removed_pattern": None,
        "impact":          "HIGH",
        "note":            "Archivo de configuración de sistema modificado.",
    },
    {
        "path_pattern":    None,
        "content_pattern": r"chmod\s+(777|a\+rwx|0777)",
        "removed_pattern": None,
        "impact":          "HIGH",
        "note":            "Permisos 777 asignados — acceso total a todos los usuarios.",
    },
    {
        "path_pattern":    None,
        "content_pattern": r"(eval\s*\(|exec\s*\(|system\s*\(|shell_exec|__import__\s*\()",
        "removed_pattern": None,
        "impact":          "HIGH",
        "note":            "Función de ejecución dinámica de código agregada.",
    },
    {
        "path_pattern":    r"(firewall|iptables|ufw|security_group|acl)",
        "content_pattern": None,
        "removed_pattern": None,
        "impact":          "MEDIUM",
        "note":            "Cambio en reglas de firewall o ACL.",
    },
    {
        "path_pattern":    None,
        "content_pattern": r"(http://|ftp://)",
        "removed_pattern": None,
        "impact":          "LOW",
        "note":            "URL sin cifrar (http/ftp) agregada. Preferir https.",
    },
    {
        "path_pattern":    None,
        "content_pattern": r"(debug\s*=\s*true|debug_mode\s*=\s*1|app\.debug\s*=\s*True)",
        "removed_pattern": None,
        "impact":          "MEDIUM",
        "note":            "Modo debug habilitado en el código.",
    },
]
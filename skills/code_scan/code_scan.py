"""
skills/code_scan/code_scan.py
CodeScanSkill — analiza código fuente y detecta vulnerabilidades de seguridad.

Flujo:
    run(params)
      ├─ 1. FileCollector.collect()      → lista archivos relevantes del proyecto
      ├─ 2. PatternScanner.scan()        → regex deterministas (baja tasa FP)
      ├─ 3. DependencyParser.parse()     → extrae versiones de requirements/package.json
      ├─ 4. DockerAnalyzer.analyze()     → puertos, USER root, secrets en Dockerfile
      ├─ 5. CIAnalyzer.analyze()         → secrets hardcodeados en workflows de CI/CD
      ├─ 6. _build_prompt()              → arma prompt con evidencias anotadas
      └─ 7. LLM.generate_json()          → análisis profundo + recomendaciones

Los pasos 1-5 son 100% deterministas, cero LLM.
El LLM en paso 7 interpreta contexto y genera hallazgos estructurados.

FIXES v3:
  - Truncado del código al LLM aumentado de 2000 chars a 8000 chars por archivo
  - Archivos enviados al LLM aumentados de 10 a 25
  - System prompt prohíbe explícitamente hallazgos de relleno/placeholder
  - _normalize_findings() filtra hallazgos genéricos del LLM
  - PatternScanner: múltiples matches por línea (eliminado seen_lines global)
  - _merge_deterministic_findings() genera descripciones legibles, no regex cruda
"""

from __future__ import annotations

import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm


# ── Carga del SKILL.md ────────────────────────────────────────
_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# System prompt separado — el SKILL.md es el contrato, no el system prompt
_SYSTEM_PROMPT = """
Eres un auditor de seguridad de código fuente especializado (SAST).

Tu trabajo es analizar evidencias reales de código y detectar vulnerabilidades
explotables con impacto directo en seguridad.

REGLAS CRÍTICAS (OBLIGATORIAS):
1. SOLO reportar vulnerabilidades con evidencia concreta (archivo + línea).
2. PROHIBIDO inventar hallazgos sin evidencia en el código proporcionado.
3. Cada hallazgo debe incluir fragmento EXACTO del código vulnerable.
4. Para cada hallazgo incluir CWE si no hay CVE.
5. No reportar warnings genéricos — evidencia específica siempre.
6. Confirmar o descartar los hallazgos del scanner automático con contexto.
7. Campos obligatorios: title, severity, description, evidence, recommendation, cve.
8. Responde SOLO JSON válido. Sin texto previo ni backticks.

PROHIBIDO ABSOLUTAMENTE:
- Generar hallazgos de relleno como "Sin hallazgos críticos", "Análisis completado",
  "No se encontraron vulnerabilidades", o cualquier hallazgo sin evidencia de código real.
- Si no hay vulnerabilidades reales: retornar findings: [] (lista vacía).
- No inventar hallazgos para "completar" el análisis.
- No duplicar hallazgos del scanner automático — solo enriquecerlos o descartarlos.
""".strip()

# Extensiones de código que se analizan
_CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".java", ".go", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h",
    ".yaml", ".yml", ".json", ".env",
    ".tf", ".sh", ".bash",
}

# Archivos de configuración y dependencias — siempre incluidos
_CONFIG_FILES = {
    "requirements.txt", "package.json", "Gemfile", "pom.xml",
    "build.gradle", "go.mod", "Cargo.toml",
    ".env", ".env.example", ".env.local", ".env.production",
    "settings.py", "config.py", "application.properties",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "Gemfile.lock",
    "Cargo.lock", "go.sum", "yarn.lock", "package-lock.json",
}

# Directorios a ignorar siempre
_IGNORE_DIRS = {
    "node_modules", ".git", "__pycache__", ".pytest_cache",
    "venv", ".venv", "env", "dist", "build", ".next",
    "target", "vendor", ".idea", ".vscode",
}

# Límites de análisis
_MAX_FILE_SIZE      = 500_000   # bytes
_MAX_FILES          = 500       # archivos totales a recolectar
_MAX_LINES_PER_FILE = 1000      # líneas a leer por archivo
_MAX_CHARS_PER_FILE = 12_000    # chars por archivo al LLM
_MAX_FILES_TO_LLM   = 40        # archivos a enviar al LLM
_CONTEXT_LINES      = 8         # líneas de contexto alrededor de cada match

# Regex para detectar hallazgos de relleno del LLM estructuralmente
# Un hallazgo de relleno: severity=INFO + evidencia sin "archivo:línea" real
# En lugar de keywords frágiles, detectamos por ausencia de evidencia real
_FILLER_EVIDENCE_RE = re.compile(
    r'(?:pipeline|análisis|análisis|no se encontr|sin hallazg|completado|ejecutado|'
    r'no encontr|vulnerabilidades críticas|sin vulnerabilid)',
    re.IGNORECASE,
)

# Regex que detecta evidencia real — debe tener archivo:línea o ruta de archivo
_REAL_EVIDENCE_RE = re.compile(
    r'(?:[a-zA-Z0-9_\-]+\.[a-zA-Z]{1,5}:\d+|'   # archivo.ext:N
    r'\\[a-zA-Z]|'                                 # ruta Windows
    r'/[a-zA-Z])',                                 # ruta Unix
    re.IGNORECASE,
)

# Versiones con CVEs conocidos para dependencias Python comunes
_VULNERABLE_PYTHON_DEPS: dict[str, list[dict]] = {
    "django": [
        {"max": "3.2.19", "cve": "CVE-2023-36053", "severity": "HIGH",
         "desc": "ReDoS en EmailValidator"},
        {"max": "4.1.9",  "cve": "CVE-2023-31047", "severity": "CRITICAL",
         "desc": "Bypass de validación de archivos"},
    ],
    "flask": [
        {"max": "2.2.4", "cve": "CVE-2023-25577", "severity": "HIGH",
         "desc": "DoS via multipart/form-data malformado"},
    ],
    "requests": [
        {"max": "2.31.0", "cve": "CVE-2023-32681", "severity": "MEDIUM",
         "desc": "Leak de credenciales en redirect entre hosts"},
    ],
    "pillow": [
        {"max": "9.5.0", "cve": "CVE-2023-44271", "severity": "HIGH",
         "desc": "DoS via imagen TIFF maliciosa"},
    ],
    "cryptography": [
        {"max": "41.0.0", "cve": "CVE-2023-38325", "severity": "HIGH",
         "desc": "Invalid cert accepted in some cases"},
    ],
    "paramiko": [
        {"max": "3.3.0", "cve": "CVE-2023-48795", "severity": "MEDIUM",
         "desc": "Terrapin SSH protocol downgrade"},
    ],
    "pyyaml": [
        {"max": "6.0", "cve": "CVE-2020-14343", "severity": "CRITICAL",
         "desc": "RCE via yaml.load() sin SafeLoader"},
    ],
    "urllib3": [
        {"max": "1.26.17", "cve": "CVE-2023-43804", "severity": "MEDIUM",
         "desc": "Cookie leak en redirect"},
        {"max": "2.0.5",   "cve": "CVE-2023-45803", "severity": "MEDIUM",
         "desc": "HTTP request smuggling"},
    ],
}


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

@dataclass
class PatternMatch:
    file:     str
    line:     int
    content:  str
    pattern:  str
    severity: str
    title:    str
    cwe:      str = ""
    # Descripción legible para humanos — no la regex cruda
    human_desc: str = ""
    recommendation: str = ""


@dataclass
class FileContent:
    path:      str
    language:  str
    lines:     int
    content:   str
    is_config: bool = False


@dataclass
class DependencyIssue:
    package:  str
    version:  str
    cve:      str
    severity: str
    desc:     str
    file:     str


@dataclass
class InfraIssue:
    file:     str
    line:     int
    title:    str
    severity: str
    evidence: str
    cwe:      str = ""
    description: str = ""
    recommendation: str = ""


# ═══════════════════════════════════════════════════════════
# SKILL
# ═══════════════════════════════════════════════════════════

class CodeScanSkill:
    """
    Skill de análisis de vulnerabilidades en código fuente.

    Uso:
        skill = CodeScanSkill()
        result = await skill.run({"scan_path": "./mi_proyecto"})
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm     = llm or get_llm()
        self._scanner = PatternScanner()

    async def run(self, params: dict) -> dict:
        scan_path = params.get("scan_path", "")
        context   = params.get("context", "")
        focus     = params.get("focus", [])

        if not scan_path:
            return _empty_result("No se proporcionó scan_path.")

        path = Path(scan_path)
        if not path.exists():
            return _empty_result(f"Ruta no encontrada: {scan_path}")

        start = time.time()

        # 1. Recolectar archivos
        collector = FileCollector(path)
        files = collector.collect()

        if not files:
            return _empty_result(f"No se encontraron archivos de código en: {scan_path}")

        # 2. Scanner de patrones determinista
        all_matches: list[PatternMatch] = []
        for fc in files:
            all_matches.extend(self._scanner.scan(fc))

        # 3. Análisis de dependencias con versiones reales
        dep_issues = DependencyParser.parse(files)

        # 4. Análisis de Dockerfile / docker-compose
        infra_issues = DockerAnalyzer.analyze(files)

        # 5. Análisis de CI/CD
        ci_issues = CIAnalyzer.analyze(path)

        # 6. Construir prompt con evidencias anotadas
        prompt = _build_prompt(
            scan_path    = str(path),
            files        = files,
            matches      = all_matches,
            dep_issues   = dep_issues,
            infra_issues = infra_issues,
            ci_issues    = ci_issues,
            context      = context,
            focus        = focus,
        )

        # 7. LLM analiza y genera hallazgos estructurados
        result = self._llm.generate_json(
            prompt,
            system   = _SYSTEM_PROMPT,
            fallback = _empty_result("LLM no retornó JSON válido."),
        )

        # 8. Normalizar y filtrar hallazgos del LLM
        result["findings"] = _normalize_findings(result.get("findings", []))

        # 9. Agregar findings deterministas que el LLM pudo omitir
        result["findings"] = _merge_deterministic_findings(
            llm_findings = result["findings"],
            matches      = all_matches,
            dep_issues   = dep_issues,
            infra_issues = infra_issues,
            ci_issues    = ci_issues,
        )

        duration = round(time.time() - start, 2)
        languages = list({fc.language for fc in files if fc.language != "unknown"})

        result.setdefault("output", {}).update({
            "files_analyzed":       len(files),
            "lines_analyzed":       sum(fc.lines for fc in files),
            "languages_detected":   languages,
            "dependencies_checked": any(fc.is_config for fc in files),
            "high_risk_files":      _high_risk_files(all_matches),
            "pattern_matches":      len(all_matches),
            "dependency_issues":    len(dep_issues),
            "infra_issues":         len(infra_issues) + len(ci_issues),
        })

        result.setdefault("metadata", {}).update({
            "scan_path":             str(path.resolve()),
            "scan_duration_seconds": duration,
        })

        return result


# ═══════════════════════════════════════════════════════════
# RECOLECTOR DE ARCHIVOS
# ═══════════════════════════════════════════════════════════

class FileCollector:
    def __init__(self, root: Path) -> None:
        self._root = root

    def collect(self) -> list[FileContent]:
        if self._root.is_file():
            fc = self._read_file(self._root)
            return [fc] if fc else []

        candidates = self._gather_candidates()
        files: list[FileContent] = []
        for path in candidates[:_MAX_FILES]:
            fc = self._read_file(path)
            if fc:
                files.append(fc)
        return files

    def _gather_candidates(self) -> list[Path]:
        config_files: list[Path] = []
        code_files:   list[Path] = []

        for path in self._root.rglob("*"):
            if not path.is_file():
                continue
            if any(part in _IGNORE_DIRS for part in path.parts):
                continue
            if path.stat().st_size > _MAX_FILE_SIZE:
                continue
            if path.name in _CONFIG_FILES:
                config_files.append(path)
            elif path.suffix.lower() in _CODE_EXTENSIONS:
                code_files.append(path)

        return config_files + code_files

    def _read_file(self, path: Path) -> FileContent | None:
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
        except (OSError, PermissionError):
            return None

        lines     = raw.splitlines()
        truncated = "\n".join(lines[:_MAX_LINES_PER_FILE])

        return FileContent(
            path      = str(path),
            language  = _detect_language(path),
            lines     = len(lines),
            content   = truncated,
            is_config = path.name in _CONFIG_FILES,
        )


# ═══════════════════════════════════════════════════════════
# SCANNER DE PATRONES (DETERMINISTA)
# ═══════════════════════════════════════════════════════════

class PatternScanner:
    """
    Escaneo determinista con regex diseñados para baja tasa de falsos positivos.
    Permite múltiples matches por línea (diferentes patrones).
    """

    _COMMENT_PREFIXES = re.compile(
        r"^\s*(#|//|/\*|\*|\"\"\"|\'\'\'"
        r"|<!--"
        r"|--"
        r"|REM\s"
        r")",
        re.IGNORECASE,
    )

    _PLACEHOLDER_VALUES = re.compile(
        r'(your[_-]?|my[_-]?|example|placeholder|changeme'
        r'|xxx+|<.*>|\*+|insert[_-]?here)',
        re.IGNORECASE,
    )

    def scan(self, fc: FileContent) -> list[PatternMatch]:
        matches: list[PatternMatch] = []
        # FIX Bug 5: ya no usamos seen_lines global — permitimos múltiples
        # patrones por línea pero evitamos el mismo patrón+línea duplicado
        seen: set[tuple[int, str]] = set()

        for i, line in enumerate(fc.content.splitlines(), 1):
            if self._COMMENT_PREFIXES.match(line):
                continue

            for pdef in _PATTERNS:
                m = re.search(pdef["pattern"], line, re.IGNORECASE)
                if not m:
                    continue

                captured = m.group(0)
                if self._PLACEHOLDER_VALUES.search(captured):
                    continue

                key = (i, pdef["title"])
                if key in seen:
                    continue
                seen.add(key)

                matches.append(PatternMatch(
                    file            = fc.path,
                    line            = i,
                    content         = line,
                    pattern         = pdef["pattern"],
                    severity        = pdef["severity"],
                    title           = pdef["title"],
                    cwe             = pdef.get("cwe", ""),
                    human_desc      = pdef.get("human_desc", ""),
                    recommendation  = pdef.get("recommendation", ""),
                ))

        return matches


_PATTERNS: list[dict] = [

    # ── Credenciales hardcodeadas ─────────────────────────────
    {
        "pattern":        r'(?:password|passwd|pwd)\s*=\s*["\'][^"\']{6,}["\']',
        "severity":       "CRITICAL",
        "title":          "Contraseña hardcodeada",
        "cwe":            "CWE-798",
        "human_desc":     "Contraseña asignada directamente en el código fuente. Cualquier persona con acceso al repositorio puede obtenerla.",
        "recommendation": "Usar variables de entorno (os.environ.get) o un gestor de secretos (Vault, AWS Secrets Manager).",
    },
    {
        "pattern":        r'(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|auth[_-]?token|access[_-]?token)\s*=\s*["\'][^"\']{10,}["\']',
        "severity":       "CRITICAL",
        "title":          "API key o secret hardcodeado",
        "cwe":            "CWE-798",
        "human_desc":     "Clave de API o token de autenticación hardcodeado en el código fuente.",
        "recommendation": "Mover a variable de entorno. Rotar el secreto actual inmediatamente si ya está en un repositorio compartido.",
    },
    {
        "pattern":        r'sk-[a-zA-Z0-9]{20,}',
        "severity":       "CRITICAL",
        "title":          "Token de OpenAI expuesto",
        "cwe":            "CWE-312",
        "human_desc":     "Token de OpenAI (sk-...) hardcodeado. Permite a terceros realizar llamadas a la API con tu cuenta.",
        "recommendation": "Revocar el token en platform.openai.com/api-keys y mover a variable de entorno.",
    },
    {
        "pattern":        r'ghp_[a-zA-Z0-9]{36}',
        "severity":       "CRITICAL",
        "title":          "GitHub Personal Access Token expuesto",
        "cwe":            "CWE-312",
        "human_desc":     "GitHub PAT hardcodeado. Da acceso a repositorios privados con los permisos del token.",
        "recommendation": "Revocar en github.com/settings/tokens y usar GITHUB_TOKEN o secretos de Actions.",
    },
    {
        "pattern":        r'AKIA[0-9A-Z]{16}',
        "severity":       "CRITICAL",
        "title":          "AWS Access Key ID expuesto",
        "cwe":            "CWE-312",
        "human_desc":     "AWS Access Key ID hardcodeado. Junto con el secret key permite acceso completo a servicios AWS.",
        "recommendation": "Revocar en AWS IAM console. Usar IAM roles o AWS Secrets Manager.",
    },
    {
        "pattern":        r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "severity":       "CRITICAL",
        "title":          "Clave privada PEM hardcodeada en código",
        "cwe":            "CWE-321",
        "human_desc":     "Clave privada criptográfica embebida directamente en el código fuente.",
        "recommendation": "Eliminar del código. Cargar desde archivo o variable de entorno fuera del repositorio.",
    },
    {
        "pattern":        r'(?:mysql|postgresql|postgres|mongodb|redis)://[^@\s]+:[^@\s]+@',
        "severity":       "CRITICAL",
        "title":          "Connection string de DB con credenciales hardcodeadas",
        "cwe":            "CWE-259",
        "human_desc":     "URL de conexión a base de datos con usuario y contraseña embebidos.",
        "recommendation": "Usar DATABASE_URL desde variable de entorno. Nunca incluir credenciales en la URL hardcodeada.",
    },

    # ── Ejecución dinámica de código ──────────────────────────
    {
        "pattern":        r'\beval\s*\(',
        "severity":       "HIGH",
        "title":          "Uso de eval() — ejecución dinámica de código",
        "cwe":            "CWE-95",
        "human_desc":     "eval() ejecuta código arbitrario. Si recibe input de usuario, permite RCE.",
        "recommendation": "Eliminar eval(). Usar ast.literal_eval() para estructuras de datos Python simples.",
    },
    {
        "pattern":        r'\bexec\s*\(\s*(?:request|input|params|args|data|body|query)',
        "severity":       "HIGH",
        "title":          "exec() con input de usuario — RCE potencial",
        "cwe":            "CWE-78",
        "human_desc":     "exec() recibe input controlable por el usuario. Permite ejecución remota de código.",
        "recommendation": "Eliminar exec() con input de usuario. Usar allowlists para operaciones permitidas.",
    },
    {
        "pattern":        r'subprocess\.(?:call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True',
        "severity":       "HIGH",
        "title":          "subprocess con shell=True — command injection potencial",
        "cwe":            "CWE-78",
        "human_desc":     "shell=True pasa el comando al shell del sistema. Si incluye input de usuario, permite inyección de comandos.",
        "recommendation": "Usar shell=False y pasar argumentos como lista: subprocess.run(['cmd', arg1, arg2]).",
    },
    {
        "pattern":        r'os\.system\s*\(',
        "severity":       "HIGH",
        "title":          "os.system() — ejecución de comandos del sistema",
        "cwe":            "CWE-78",
        "human_desc":     "os.system() pasa el comando al shell. Vulnerable a command injection si incluye input de usuario.",
        "recommendation": "Usar subprocess.run() con lista de argumentos y shell=False.",
    },

    # ── Deserialización insegura ──────────────────────────────
    {
        "pattern":        r'\bpickle\.loads?\s*\(',
        "severity":       "HIGH",
        "title":          "pickle.load() inseguro — RCE en deserialización",
        "cwe":            "CWE-502",
        "human_desc":     "pickle puede ejecutar código arbitrario al deserializar. Si el input viene de una fuente no confiable, permite RCE.",
        "recommendation": "No usar pickle con datos externos. Usar JSON, msgpack, o protobuf para serialización segura.",
    },
    {
        "pattern":        r'\byaml\.load\s*\([^,)]+\)',
        "severity":       "HIGH",
        "title":          "yaml.load() sin SafeLoader — RCE potencial",
        "cwe":            "CWE-502",
        "human_desc":     "yaml.load() sin Loader=SafeLoader puede ejecutar código Python arbitrario en el YAML.",
        "recommendation": "Cambiar a yaml.safe_load() o yaml.load(data, Loader=yaml.SafeLoader).",
    },
    {
        "pattern":        r'JSON\.parse\s*\([^)]*(?:req\.|request\.|body|params)',
        "severity":       "MEDIUM",
        "title":          "JSON.parse() con input de usuario sin validación",
        "cwe":            "CWE-20",
        "human_desc":     "JSON.parse() recibe input de usuario sin validación previa. Puede causar errores no controlados o prototype pollution.",
        "recommendation": "Validar y sanitizar el input antes de parsear. Usar try/catch y schemas de validación (Joi, Zod).",
    },

    # ── SQL Injection ─────────────────────────────────────────
    {
        "pattern":        r'(?:execute|query|raw)\s*\(\s*["\']?\s*(?:SELECT|INSERT|UPDATE|DELETE).*(?:%s|%d|\{|\+\s*[a-z]|f["\'])',
        "severity":       "CRITICAL",
        "title":          "SQL injection — query construida con formato de string",
        "cwe":            "CWE-89",
        "human_desc":     "Query SQL construida con interpolación de strings. Permite SQL injection si incluye input de usuario.",
        "recommendation": "Usar queries parametrizadas: cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))",
    },
    {
        "pattern":        r'\.filter\s*\(\s*[^)]*__.*=.*(?:request|input|params|args)',
        "severity":       "HIGH",
        "title":          "ORM filter con input de usuario sin sanitizar",
        "cwe":            "CWE-89",
        "human_desc":     "Filtro de ORM construido con input de usuario. Puede permitir filtros no autorizados o inyección.",
        "recommendation": "Validar el campo de filtro contra un allowlist antes de pasarlo al ORM.",
    },

    # ── XSS ──────────────────────────────────────────────────
    {
        "pattern":        r'\.innerHTML\s*=\s*(?![\s]*["\'])',
        "severity":       "HIGH",
        "title":          "innerHTML con variable — XSS potencial",
        "cwe":            "CWE-79",
        "human_desc":     "innerHTML acepta HTML sin sanitizar. Si el valor incluye input de usuario, permite XSS.",
        "recommendation": "Usar textContent en lugar de innerHTML. Si necesitas HTML, usar DOMPurify.sanitize().",
    },
    {
        "pattern":        r'document\.write\s*\(',
        "severity":       "MEDIUM",
        "title":          "document.write() — XSS potencial",
        "cwe":            "CWE-79",
        "human_desc":     "document.write() inserta HTML sin sanitizar en el DOM.",
        "recommendation": "Usar createElement y appendChild en lugar de document.write().",
    },
    {
        "pattern":        r'dangerouslySetInnerHTML',
        "severity":       "HIGH",
        "title":          "dangerouslySetInnerHTML detectado en React",
        "cwe":            "CWE-79",
        "human_desc":     "dangerouslySetInnerHTML bypass las protecciones XSS de React. Cualquier HTML no sanitizado puede causar XSS.",
        "recommendation": "Sanitizar con DOMPurify antes: dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(content) }}",
    },

    # ── Path traversal ────────────────────────────────────────
    {
        "pattern":        r'open\s*\(\s*(?:request\.|input\(|params\[|args\[|data\[)',
        "severity":       "HIGH",
        "title":          "open() con input de usuario — path traversal potencial",
        "cwe":            "CWE-22",
        "human_desc":     "open() recibe un path construido con input de usuario. Permite leer archivos arbitrarios del sistema.",
        "recommendation": "Usar pathlib para resolver y validar el path. Verificar que esté dentro del directorio permitido: path.resolve().startswith(base_dir)",
    },
    {
        "pattern":        r'tarfile\.extractall\s*\(',
        "severity":       "HIGH",
        "title":          "tarfile.extractall() vulnerable a path traversal (zip slip)",
        "cwe":            "CWE-22",
        "human_desc":     "extractall() sin filtro de miembros puede extraer archivos fuera del directorio destino (zip slip attack).",
        "recommendation": "Filtrar miembros antes de extraer: solo extraer paths que empiecen por el directorio destino.",
    },
    {
        "pattern":        r'zipfile\.extractall\s*\(',
        "severity":       "HIGH",
        "title":          "zipfile.extractall() vulnerable a path traversal (zip slip)",
        "cwe":            "CWE-22",
        "human_desc":     "extractall() sin validación puede extraer archivos a rutas arbitrarias del sistema.",
        "recommendation": "Validar cada ZipInfo.filename antes de extraer. Rechazar paths con '..' o que empiecen por '/'.",
    },

    # ── JWT inseguro ──────────────────────────────────────────
    {
        "pattern":        r'(?:verify\s*=\s*False|algorithms\s*=\s*\[\s*["\']none["\'])',
        "severity":       "CRITICAL",
        "title":          "JWT sin verificación de firma",
        "cwe":            "CWE-347",
        "human_desc":     "La firma del JWT no se verifica. Cualquier atacante puede forjar tokens con cualquier payload.",
        "recommendation": "Siempre verificar la firma: jwt.decode(token, secret, algorithms=['HS256']). Nunca usar alg=none.",
    },
    {
        "pattern":        r'jwt\.decode\s*\([^)]*options\s*=\s*\{[^}]*verify',
        "severity":       "HIGH",
        "title":          "JWT decode con verificación modificada",
        "cwe":            "CWE-347",
        "human_desc":     "Las opciones de verificación del JWT están siendo modificadas. Revisar si alguna verificación está deshabilitada.",
        "recommendation": "No deshabilitar ninguna verificación de JWT en producción.",
    },
    {
        "pattern":        r'jwt\.sign\s*\(',
        "severity":       "LOW",
        "title":          "JWT generado — verificar que incluye expiración",
        "cwe":            "CWE-613",
        "human_desc":     "Se genera un JWT. Verificar que incluye el campo 'exp' para evitar tokens sin expiración.",
        "recommendation": "Siempre incluir expiración: jwt.sign(payload, secret, { expiresIn: '1h' })",
    },

    # ── Criptografía débil ────────────────────────────────────
    {
        "pattern":        r'hashlib\.(?:md5|sha1)\s*\(',
        "severity":       "MEDIUM",
        "title":          "Hash débil MD5/SHA1",
        "cwe":            "CWE-327",
        "human_desc":     "MD5 y SHA1 son algoritmos rotos para contraseñas. No deben usarse para hash de passwords.",
        "recommendation": "Para contraseñas usar bcrypt, argon2, o scrypt. Para checksums de integridad, usar SHA-256.",
    },
    {
        "pattern":        r'\brandom\.(?:random|randint|choice|randrange)\s*\(',
        "severity":       "LOW",
        "title":          "random no criptográfico",
        "cwe":            "CWE-338",
        "human_desc":     "random no es criptográficamente seguro. Predecible si se usa para tokens o sesiones.",
        "recommendation": "Usar secrets.token_hex() o secrets.token_urlsafe() para tokens de seguridad.",
    },
    {
        "pattern":        r'DES\.|Blowfish\.|RC4\.',
        "severity":       "HIGH",
        "title":          "Algoritmo de cifrado inseguro (DES/Blowfish/RC4)",
        "cwe":            "CWE-327",
        "human_desc":     "DES, Blowfish y RC4 son algoritmos con vulnerabilidades conocidas y no deben usarse.",
        "recommendation": "Usar AES-256-GCM o ChaCha20-Poly1305.",
    },

    # ── TLS inseguro ─────────────────────────────────────────
    {
        "pattern":        r'verify\s*=\s*False',
        "severity":       "HIGH",
        "title":          "TLS certificate verification deshabilitado",
        "cwe":            "CWE-295",
        "human_desc":     "verify=False deshabilita la validación del certificado TLS. Permite ataques man-in-the-middle.",
        "recommendation": "Siempre usar verify=True (default). Si hay problemas de certificado, configurar el CA bundle correctamente.",
    },
    {
        "pattern":        r'_create_unverified_context\s*\(',
        "severity":       "HIGH",
        "title":          "SSL context sin validación de certificado",
        "cwe":            "CWE-295",
        "human_desc":     "ssl._create_unverified_context() crea un contexto SSL que no verifica certificados.",
        "recommendation": "Usar ssl.create_default_context() que verifica certificados por defecto.",
    },

    # ── Debug en producción ───────────────────────────────────
    {
        "pattern":        r'\bDEBUG\s*=\s*True\b',
        "severity":       "MEDIUM",
        "title":          "DEBUG=True activo",
        "cwe":            "CWE-489",
        "human_desc":     "DEBUG=True expone stack traces completos, variables de entorno y configuración interna al usuario.",
        "recommendation": "Asegurar DEBUG=False en producción. Usar variables de entorno: DEBUG = os.environ.get('DEBUG', 'False') == 'True'",
    },
    {
        "pattern":        r'(?:console\.log|print)\s*\([^)]*(?:password|secret|token|key)',
        "severity":       "LOW",
        "title":          "Logging de datos sensibles",
        "cwe":            "CWE-532",
        "human_desc":     "Se están registrando datos sensibles en logs. Pueden quedar expuestos en archivos de log o sistemas de monitoreo.",
        "recommendation": "Nunca loguear contraseñas, tokens o claves. Usar máscaras: log('token: ***') si necesitas indicar la presencia.",
    },

    # ── SSRF ─────────────────────────────────────────────────
    {
        "pattern":        r'(?:requests\.get|requests\.post|urllib\.request\.urlopen|fetch)\s*\([^)]*(?:request\.|input\(|params\[|args\[)',
        "severity":       "HIGH",
        "title":          "SSRF potencial — HTTP request con URL de usuario",
        "cwe":            "CWE-918",
        "human_desc":     "Se realiza una petición HTTP con una URL controlada por el usuario. Permite SSRF hacia servicios internos.",
        "recommendation": "Validar la URL contra un allowlist de dominios. Bloquear rangos de IPs privadas (127.x, 10.x, 172.16.x, 192.168.x).",
    },

    # ── XXE ──────────────────────────────────────────────────
    {
        "pattern":        r'xml\.etree\.ElementTree\.parse\s*\(',
        "severity":       "HIGH",
        "title":          "ElementTree.parse() — potencialmente vulnerable a XXE",
        "cwe":            "CWE-611",
        "human_desc":     "xml.etree.ElementTree puede procesar entidades XML externas en versiones antiguas de Python.",
        "recommendation": "Usar defusedxml.ElementTree en su lugar, que deshabilita entidades externas por defecto.",
    },
    {
        "pattern":        r'lxml\.etree\.parse\s*\(',
        "severity":       "HIGH",
        "title":          "lxml.etree.parse() — potencialmente vulnerable a XXE",
        "cwe":            "CWE-611",
        "human_desc":     "lxml por defecto habilita entidades XML externas. Con input de usuario permite leer archivos del servidor.",
        "recommendation": "Usar XMLParser con resolve_entities=False: lxml.etree.XMLParser(resolve_entities=False)",
    },

    # ── Node Command Injection ────────────────────────────────
    {
        "pattern":        r'child_process\.(?:exec|execSync)\s*\(',
        "severity":       "HIGH",
        "title":          "child_process.exec() detectado",
        "cwe":            "CWE-78",
        "human_desc":     "exec() pasa el comando al shell. Si incluye input de usuario, permite command injection.",
        "recommendation": "Usar execFile() o spawn() con argumentos separados, nunca construir el comando concatenando strings.",
    },

    # ── Cookies inseguras ─────────────────────────────────────
    {
        "pattern":        r'set_cookie\s*\(',
        "severity":       "LOW",
        "title":          "Cookie detectada — verificar flags de seguridad",
        "cwe":            "CWE-614",
        "human_desc":     "Se está estableciendo una cookie. Verificar que incluye Secure, HttpOnly y SameSite.",
        "recommendation": "response.set_cookie(key, value, secure=True, httponly=True, samesite='Strict')",
    },
]


# ═══════════════════════════════════════════════════════════
# DEPENDENCY PARSER
# ═══════════════════════════════════════════════════════════

class DependencyParser:
    @staticmethod
    def parse(files: list[FileContent]) -> list[DependencyIssue]:
        issues: list[DependencyIssue] = []
        for fc in files:
            name = Path(fc.path).name
            if name == "requirements.txt":
                issues.extend(DependencyParser._parse_requirements(fc))
        return issues

    @staticmethod
    def _parse_requirements(fc: FileContent) -> list[DependencyIssue]:
        issues: list[DependencyIssue] = []
        for line in fc.content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r'^([a-zA-Z0-9_\-]+)\s*[=<>!~]+\s*([0-9][0-9a-z.\-]*)', line)
            if not m:
                continue
            pkg     = m.group(1).lower()
            version = m.group(2)
            if pkg not in _VULNERABLE_PYTHON_DEPS:
                continue
            for vuln in _VULNERABLE_PYTHON_DEPS[pkg]:
                if _version_lte(version, vuln["max"]):
                    issues.append(DependencyIssue(
                        package  = pkg,
                        version  = version,
                        cve      = vuln["cve"],
                        severity = vuln["severity"],
                        desc     = vuln["desc"],
                        file     = fc.path,
                    ))
        return issues


# ═══════════════════════════════════════════════════════════
# DOCKER ANALYZER
# ═══════════════════════════════════════════════════════════

class DockerAnalyzer:
    @staticmethod
    def analyze(files: list[FileContent]) -> list[InfraIssue]:
        issues: list[InfraIssue] = []
        for fc in files:
            name = Path(fc.path).name.lower()
            if name == "dockerfile":
                issues.extend(DockerAnalyzer._analyze_dockerfile(fc))
            elif name in ("docker-compose.yml", "docker-compose.yaml"):
                issues.extend(DockerAnalyzer._analyze_compose(fc))
        return issues

    @staticmethod
    def _analyze_dockerfile(fc: FileContent) -> list[InfraIssue]:
        issues: list[InfraIssue] = []
        for i, line in enumerate(fc.content.splitlines(), 1):
            stripped = line.strip()

            if re.match(r'^USER\s+root\b', stripped, re.IGNORECASE):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "Contenedor ejecuta como root",
                    severity    = "HIGH", evidence=stripped, cwe="CWE-250",
                    description = "El contenedor corre como root. Si el proceso es comprometido, el atacante tiene privilegios de root en el host.",
                    recommendation = "Agregar al Dockerfile: RUN adduser --disabled-password appuser && USER appuser",
                ))

            if re.match(r'^ARG\s+(?:password|secret|key|token|api)', stripped, re.IGNORECASE):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "ARG con nombre sensible — visible en docker history",
                    severity    = "MEDIUM", evidence=stripped, cwe="CWE-312",
                    description = "Los ARG de Docker quedan registrados en el historial de la imagen y son visibles con 'docker history'.",
                    recommendation = "Usar Docker secrets o pasar secretos en runtime con --env-file en lugar de ARG.",
                ))

            m = re.match(r'^ENV\s+(?:password|secret|key|token|api[_-]?key)\s*=?\s*\S+',
                         stripped, re.IGNORECASE)
            if m:
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "ENV con secreto hardcodeado en Dockerfile",
                    severity    = "HIGH", evidence=stripped, cwe="CWE-798",
                    description = "Variables de entorno con secretos hardcodeados en el Dockerfile quedan en el historial de la imagen.",
                    recommendation = "Pasar secrets en runtime: docker run --env-file .env o usar Docker secrets.",
                ))

            if re.match(r'^ADD\s+https?://', stripped, re.IGNORECASE):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "ADD con URL remota — sin verificación de integridad",
                    severity    = "MEDIUM", evidence=stripped, cwe="CWE-494",
                    description = "ADD con URL descarga el archivo sin verificar su integridad (hash). Vulnerable a supply chain attacks.",
                    recommendation = "Usar RUN curl + verificación de hash SHA256 en lugar de ADD con URL.",
                ))

            if re.match(r'^FROM\s+\S+:latest\b', stripped, re.IGNORECASE):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "FROM con tag :latest — imagen no determinista",
                    severity    = "LOW", evidence=stripped, cwe="",
                    description = "El tag :latest puede cambiar entre builds, causando comportamientos impredecibles y riesgos de supply chain.",
                    recommendation = "Usar un tag específico de versión: FROM node:18.17.1-alpine",
                ))

        return issues

    @staticmethod
    def _analyze_compose(fc: FileContent) -> list[InfraIssue]:
        issues: list[InfraIssue] = []
        for i, line in enumerate(fc.content.splitlines(), 1):
            stripped = line.strip()

            if re.search(r'[-]\s*["\']?0\.0\.0\.0:\d+:\d+', stripped):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "Puerto expuesto en 0.0.0.0",
                    severity    = "MEDIUM", evidence=stripped, cwe="CWE-668",
                    description = "El puerto está expuesto en todas las interfaces de red, incluyendo interfaces públicas.",
                    recommendation = "Exponer solo en localhost cuando sea posible: '127.0.0.1:PORT:PORT'",
                ))

            m = re.search(r'(?:PASSWORD|SECRET|API_KEY|TOKEN)\s*[:=]\s*\S{6,}',
                          stripped, re.IGNORECASE)
            if m:
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "Secreto hardcodeado en docker-compose",
                    severity    = "HIGH", evidence=stripped, cwe="CWE-798",
                    description = "Variable de entorno con secreto hardcodeado en docker-compose.yml.",
                    recommendation = "Usar archivos .env o Docker secrets: variable: ${VARIABLE}",
                ))

            if re.search(r'/var/run/docker\.sock', stripped):
                issues.append(InfraIssue(
                    file        = fc.path, line=i,
                    title       = "Docker socket montado — escape de contenedor posible",
                    severity    = "CRITICAL", evidence=stripped, cwe="CWE-269",
                    description = "Montar el socket de Docker da al contenedor control total del host, equivalente a acceso root.",
                    recommendation = "Evitar montar el Docker socket. Si es necesario, usar alternativas como Podman rootless o socket proxy.",
                ))

        return issues


# ═══════════════════════════════════════════════════════════
# CI ANALYZER
# ═══════════════════════════════════════════════════════════

class CIAnalyzer:
    @staticmethod
    def analyze(root: Path) -> list[InfraIssue]:
        issues: list[InfraIssue] = []

        workflows_dir = root / ".github" / "workflows"
        if workflows_dir.exists():
            for wf in list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml")):
                issues.extend(CIAnalyzer._scan_file(wf))

        gitlab_ci = root / ".gitlab-ci.yml"
        if gitlab_ci.exists():
            issues.extend(CIAnalyzer._scan_file(gitlab_ci))

        return issues

    @staticmethod
    def _scan_file(path: Path) -> list[InfraIssue]:
        issues: list[InfraIssue] = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        for i, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()

            m = re.search(
                r'(?:password|api[_-]?key|secret|token)\s*[:=]\s*["\']?[a-zA-Z0-9+/]{12,}["\']?',
                stripped, re.IGNORECASE,
            )
            if m and "${{" not in stripped and "${" not in stripped:
                issues.append(InfraIssue(
                    file        = str(path), line=i,
                    title       = "Secreto hardcodeado en workflow de CI/CD",
                    severity    = "CRITICAL", evidence=stripped, cwe="CWE-798",
                    description = "Secreto hardcodeado directamente en el workflow. Cualquier persona con acceso al repo puede verlo.",
                    recommendation = "Usar GitHub Actions Secrets: ${{ secrets.MI_SECRETO }}",
                ))

            if "pull_request_target" in stripped:
                issues.append(InfraIssue(
                    file        = str(path), line=i,
                    title       = "pull_request_target — riesgo de RCE desde PRs externos",
                    severity    = "HIGH", evidence=stripped, cwe="CWE-913",
                    description = "pull_request_target ejecuta con los secretos del repositorio base. PRs maliciosos pueden exfiltrar secretos.",
                    recommendation = "Revisar que el checkout no use la rama del PR con acceso a secretos. Ver GHSA-2c66-f7jc-7qp6.",
                ))

        return issues


# ═══════════════════════════════════════════════════════════
# NORMALIZACIÓN DE FINDINGS
# ═══════════════════════════════════════════════════════════

_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _normalize_findings(findings: list[dict]) -> list[dict]:
    """
    Valida y normaliza findings del LLM.
    Detecta hallazgos de relleno estructuralmente:
    - Un hallazgo INFO sin evidencia real (archivo:línea) es relleno.
    - Un hallazgo con evidencia que parece texto genérico es relleno.
    Esta detección es robusta ante variaciones de frase del LLM.
    """
    normalized: list[dict] = []

    for f in findings:
        if not isinstance(f, dict):
            continue

        title       = str(f.get("title", "")).strip()
        description = str(f.get("description", "")).strip()
        evidence    = str(f.get("evidence", "")).strip()

        if not title or not description:
            continue

        severity = str(f.get("severity", "INFO")).upper()
        if severity not in _VALID_SEVERITIES:
            severity = "INFO"

        # Detección estructural de relleno:
        # Condición 1: severidad INFO + evidencia sin ruta de archivo real
        if severity == "INFO" and not _REAL_EVIDENCE_RE.search(evidence):
            continue

        # Condición 2: evidencia que es claramente texto genérico de relleno
        if _FILLER_EVIDENCE_RE.search(evidence) and not _REAL_EVIDENCE_RE.search(evidence):
            continue

        # Condición 3: description contiene la frase de relleno clásica del LLM
        # y no tiene evidencia de archivo real
        if (
            "no encontró vulnerabilidades" in description.lower()
            or "no se encontraron" in description.lower()
        ) and not _REAL_EVIDENCE_RE.search(evidence):
            continue

        normalized.append({
            "title":          title,
            "severity":       severity,
            "description":    description,
            "evidence":       evidence,
            "recommendation": str(f.get("recommendation", "")).strip(),
            "cve":            f.get("cve") or f.get("cwe"),
        })

    return normalized


def _merge_deterministic_findings(
    llm_findings:  list[dict],
    matches:       list[PatternMatch],
    dep_issues:    list[DependencyIssue],
    infra_issues:  list[InfraIssue],
    ci_issues:     list[InfraIssue],
) -> list[dict]:
    """
    Agrega findings deterministas que el LLM pudo haber omitido.
    FIX Bug 4: usa human_desc y recommendation del patrón, no la regex cruda.
    """
    existing_titles = {f.get("title", "").lower() for f in llm_findings}
    merged = list(llm_findings)

    for m in matches:
        title = f"{m.title} en {Path(m.file).name}"
        if title.lower() not in existing_titles:
            merged.append({
                "title":          title,
                "severity":       m.severity,
                # FIX: usar descripción legible del patrón, no la regex
                "description":    m.human_desc or f"Se detectó el patrón '{m.title}' en el código.",
                "evidence":       f"{m.file}:{m.line} — {m.content.strip()[:200]}",
                "recommendation": m.recommendation or "Revisar y corregir según mejores prácticas de seguridad.",
                "cve":            m.cwe or None,
            })
            existing_titles.add(title.lower())

    for d in dep_issues:
        title = f"{d.package} {d.version} — {d.cve}"
        if title.lower() not in existing_titles:
            merged.append({
                "title":          title,
                "severity":       d.severity,
                "description":    f"{d.package} versión {d.version} tiene {d.cve}: {d.desc}",
                "evidence":       f"{d.file} — {d.package}=={d.version}",
                "recommendation": f"Actualizar {d.package} a la última versión estable que corrija {d.cve}.",
                "cve":            d.cve,
            })
            existing_titles.add(title.lower())

    for issue in [*infra_issues, *ci_issues]:
        if issue.title.lower() not in existing_titles:
            merged.append({
                "title":          issue.title,
                "severity":       issue.severity,
                "description":    issue.description or f"Configuración insegura en {Path(issue.file).name}",
                "evidence":       f"{issue.file}:{issue.line} — {issue.evidence[:200]}",
                "recommendation": issue.recommendation or "Revisar la configuración de infraestructura.",
                "cve":            issue.cwe or None,
            })
            existing_titles.add(issue.title.lower())

    return merged


# ═══════════════════════════════════════════════════════════
# PROMPT BUILDER
# ═══════════════════════════════════════════════════════════

def _build_match_context(fc: FileContent, match_lines: set[int]) -> str:
    """
    Para cada línea con match, extrae una ventana de ±_CONTEXT_LINES líneas.
    Mucho más eficiente que enviar el archivo completo — maximiza evidencia
    dentro del límite de contexto del LLM.
    """
    all_lines = fc.content.splitlines()
    total     = len(all_lines)
    chunks: list[str] = []
    covered: set[int] = set()

    for match_line in sorted(match_lines):
        start = max(0, match_line - 1 - _CONTEXT_LINES)
        end   = min(total, match_line - 1 + _CONTEXT_LINES + 1)

        # Evitar chunks solapados — extender el anterior si están cerca
        lines: list[str] = []
        for i in range(start, end):
            lineno  = i + 1
            covered.add(lineno)
            prefix  = ">>>" if lineno in match_lines else "   "
            lines.append(f"{prefix} [{lineno}] {all_lines[i]}")

        chunks.append("\n".join(lines))

    return "\n\n--- (salto) ---\n\n".join(chunks)


def _build_prompt(
    scan_path:    str,
    files:        list[FileContent],
    matches:      list[PatternMatch],
    dep_issues:   list[DependencyIssue],
    infra_issues: list[InfraIssue],
    ci_issues:    list[InfraIssue],
    context:      str,
    focus:        list[str],
) -> str:
    # ── Resumen de archivos ───────────────────────────────────
    files_summary = "\n".join(
        f"  {Path(fc.path).name} ({fc.language}, {fc.lines} líneas)"
        + (" [CONFIG]" if fc.is_config else "")
        for fc in files[:40]
    )
    if len(files) > 40:
        files_summary += f"\n  ... y {len(files) - 40} archivos más."

    # ── Dependencias ─────────────────────────────────────────
    dep_block = "\n".join(
        f"  [{d.severity}] {d.package}=={d.version} — {d.cve}: {d.desc}"
        for d in dep_issues
    ) if dep_issues else "  Sin CVEs conocidos en dependencias."

    # ── Infraestructura ───────────────────────────────────────
    all_infra = [*infra_issues, *ci_issues]
    infra_block = "\n".join(
        f"  [{iss.severity}] {iss.title} ({iss.cwe})\n"
        f"    {Path(iss.file).name}:{iss.line} — {iss.evidence[:120]}"
        for iss in all_infra
    ) if all_infra else "  Sin issues de infraestructura detectados."

    # ── Sección 1: contexto extendido de cada match ───────────
    # Estrategia: enviar ventana de ±8 líneas por match en lugar de
    # el archivo completo. Mucho más denso en información relevante.
    files_with_matches: dict[str, set[int]] = {}
    for m in matches:
        files_with_matches.setdefault(m.file, set()).add(m.line)

    match_context_blocks: list[str] = []
    for filepath, match_line_set in files_with_matches.items():
        fc = next((f for f in files if f.path == filepath), None)
        if not fc:
            continue
        context_text = _build_match_context(fc, match_line_set)
        # Resumen de qué patterns se encontraron en este archivo
        file_matches = [m for m in matches if m.file == filepath]
        match_summary = " | ".join(
            f"[{m.severity}] línea {m.line}: {m.title}"
            for m in file_matches
        )
        match_context_blocks.append(
            f"=== {Path(filepath).name} ({fc.language}) ===\n"
            f"Alertas: {match_summary}\n\n"
            f"{context_text}"
        )

    matches_with_context = "\n\n".join(match_context_blocks) if match_context_blocks \
        else "  Sin coincidencias del scanner automático."

    # ── Sección 2: archivos sin matches (análisis de lógica) ──
    # Archivos sin matches pero relevantes: configs, archivos de lógica de negocio
    files_without_matches = [
        fc for fc in files
        if fc.path not in files_with_matches
    ]
    # Priorizar configs y archivos Python/JS con más líneas (más lógica)
    files_without_matches.sort(
        key=lambda fc: (
            0 if fc.is_config else
            1 if fc.language in ("Python", "JavaScript", "TypeScript", "PHP") else 2,
            -fc.lines,
        )
    )
    no_match_blocks: list[str] = []
    remaining_budget = _MAX_FILES_TO_LLM - len(match_context_blocks)
    for fc in files_without_matches[:max(remaining_budget, 15)]:
        truncated = "\n".join(
            f"   [{i+1}] {line}"
            for i, line in enumerate(fc.content.splitlines())
        )[:_MAX_CHARS_PER_FILE]
        no_match_blocks.append(
            f"=== {Path(fc.path).name} ({fc.language}, {fc.lines} líneas) ===\n{truncated}"
        )

    no_match_section = "\n\n".join(no_match_blocks) if no_match_blocks \
        else "  Sin archivos adicionales."

    # ── Extras ────────────────────────────────────────────────
    extras: list[str] = []
    if focus:
        extras.append(f"Enfoque especial en: {', '.join(focus)}")
    if context:
        extras.append(f"Contexto adicional:\n{context}")
    extras_block = "\n".join(extras)

    return f"""
Realiza un análisis SAST completo del proyecto.

Ruta: {scan_path}
Archivos analizados: {len(files)} total

{extras_block}

────────────────────────────────────────
INVENTARIO DE ARCHIVOS
────────────────────────────────────────
{files_summary}

────────────────────────────────────────
DEPENDENCIAS CON CVEs CONOCIDOS
────────────────────────────────────────
{dep_block}

────────────────────────────────────────
INFRAESTRUCTURA (Docker / CI/CD)
────────────────────────────────────────
{infra_block}

────────────────────────────────────────
CÓDIGO CON ALERTAS DEL SCANNER
(>>> = línea con alerta, contexto ±{_CONTEXT_LINES} líneas)
────────────────────────────────────────
{matches_with_context}

────────────────────────────────────────
CÓDIGO SIN ALERTAS (análisis de lógica)
────────────────────────────────────────
{no_match_section}

────────────────────────────────────────
INSTRUCCIONES
────────────────────────────────────────
1. Para cada alerta del scanner: confirmar con el contexto si es exploitable.
   Si source (input de usuario) puede llegar al sink (función peligrosa): CRÍTICO.
   Si no hay flujo claro de datos: reducir severidad o descartar.

2. Buscar vulnerabilidades que el scanner NO detectó:
   - IDOR: acceso a recursos por ID sin verificar ownership
   - Control de acceso roto: endpoints sin verificación de rol
   - Lógica de negocio: flujos que se pueden saltar (como /video_completado)
   - Exposición de datos: respuestas que devuelven más información de la necesaria
   - Race conditions en operaciones críticas
   - Mass assignment: formularios que aceptan campos no esperados

3. Para cada hallazgo:
   - Archivo exacto y número de línea
   - Fragmento de código vulnerable
   - CWE si no hay CVE
   - Recomendación con ejemplo de código seguro

4. PROHIBIDO:
   - Generar hallazgos sin evidencia de código real
   - Retornar hallazgos de relleno tipo "Sin hallazgos críticos"
   - Si no hay vulnerabilidades reales: findings: []

5. Responder SOLO JSON válido siguiendo el formato del SKILL.md.
""".strip()


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _detect_language(path: Path) -> str:
    mapping = {
        ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
        ".jsx": "JavaScript", ".tsx": "TypeScript", ".java": "Java",
        ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
        ".cpp": "C++", ".c": "C", ".sh": "Shell", ".bash": "Shell",
        ".tf": "Terraform", ".yaml": "YAML", ".yml": "YAML",
        ".json": "JSON", ".env": "Config",
    }
    return mapping.get(path.suffix.lower(), "unknown")


def _high_risk_files(matches: list[PatternMatch]) -> list[str]:
    critical = [m.file for m in matches if m.severity in ("CRITICAL", "HIGH")]
    counter  = Counter(critical)
    return [f for f, _ in counter.most_common(5)]


def _version_lte(version: str, max_version: str) -> bool:
    def _parts(v: str) -> list[int]:
        try:
            return [int(x) for x in re.split(r'[.\-]', v) if x.isdigit()]
        except ValueError:
            return []

    v1 = _parts(version)
    v2 = _parts(max_version)
    if not v1 or not v2:
        return False
    for a, b in zip(v1, v2):
        if a < b:
            return True
        if a > b:
            return False
    return len(v1) <= len(v2)


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "files_analyzed":       0,
            "lines_analyzed":       0,
            "languages_detected":   [],
            "dependencies_checked": False,
            "high_risk_files":      [],
            "dependency_issues":    0,
            "infra_issues":         0,
        },
        "metadata": {"error": reason},
    }
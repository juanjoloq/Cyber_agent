"""
subagents/hacking_tools/skills/web_attack/web_attack.py
WebAttackSkill — análisis y explotación controlada de aplicaciones web.

Flujo:
    run(params)
      ├─ 1. HeaderAnalyzer.analyze()  → headers y cookies (determinista)
      ├─ 2. EndpointProber.probe()    → métodos HTTP y rutas comunes
      ├─ 3. _build_prompt()           → contexto completo para el LLM
      └─ 4. LLM.generate_json()       → hallazgos con evidencia
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from services.llm.factory import BaseLLM, get_llm
from subagents.hacking_tools.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Headers de seguridad que deben estar presentes
_SECURITY_HEADERS = {
    "content-security-policy":   ("HIGH",   "Previene XSS y data injection"),
    "x-frame-options":           ("MEDIUM", "Previene clickjacking"),
    "strict-transport-security": ("HIGH",   "Fuerza HTTPS — HSTS"),
    "x-content-type-options":    ("LOW",    "Previene MIME sniffing"),
    "referrer-policy":           ("LOW",    "Controla información en Referer"),
    "permissions-policy":        ("LOW",    "Restringe acceso a APIs del navegador"),
}

# Headers que filtran información del servidor
_INFO_LEAK_HEADERS = {
    "server", "x-powered-by", "x-aspnet-version",
    "x-aspnetmvc-version", "x-generator", "x-drupal-cache",
}


@dataclass
class HeaderAnalysis:
    missing_security:  list[dict] = field(default_factory=list)
    info_leaks:        list[dict] = field(default_factory=list)
    insecure_cookies:  list[dict] = field(default_factory=list)
    cors_issues:       list[dict] = field(default_factory=list)
    raw_headers:       dict       = field(default_factory=dict)
    status_code:       int        = 0
    error:             str        = ""


@dataclass
class ProbeResult:
    allowed_methods: list[str] = field(default_factory=list)
    interesting_paths: list[str] = field(default_factory=list)
    redirects:          list[str] = field(default_factory=list)


class WebAttackSkill:
    """
    Skill de ataque web del subagente hacking_tools.

    Combina análisis determinista de headers con LLM para
    interpretación profunda y generación de hallazgos.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("hacker")

    async def run(self, params: dict) -> dict:
        """
        Ejecuta el análisis de seguridad web.

        Args:
            params: Dict con:
                - target (str): IP o dominio.
                - base_url (str): URL completa (ej: http://172.20.0.3).
                - payloads (list[dict]): Output de payload_gen.output.payloads.
                - open_ports (list[dict]): De recon, para detectar puertos web.
                - context (str): Contexto de sesión.

        Returns:
            Dict con hallazgos de seguridad web y evidencias.
        """
        target    = params.get("target", "")
        base_url  = params.get("base_url", "") or _build_base_url(target, params)
        payloads  = params.get("payloads", [])
        context   = params.get("context", "")

        if not target and not base_url:
            return _empty_result("No se proporcionó target ni base_url.")

        if not base_url:
            base_url = f"http://{target}"

        start = time.time()

        # 1. Análisis de headers (determinista)
        header_analysis = await self._analyze_headers(base_url)

        # 2. Probe de endpoints y métodos
        probe_result = await self._probe_endpoints(base_url)

        # 3. LLM interpreta y genera hallazgos completos
        prompt = _build_prompt(
            target          = target,
            base_url        = base_url,
            header_analysis = header_analysis,
            probe_result    = probe_result,
            payloads        = payloads,
            context         = context,
        )

        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retornó JSON válido."),
        )

        # Agregar hallazgos deterministas que el LLM pudo omitir
        auto_findings = _header_to_findings(header_analysis)
        existing = {f.get("title", "") for f in result.get("findings", [])}
        for f in auto_findings:
            if f["title"] not in existing:
                result.setdefault("findings", []).append(f)

        duration = round(time.time() - start, 2)
        result.setdefault("output", {}).update({
            "headers_analyzed":          header_analysis.raw_headers,
            "cookies_analyzed":          header_analysis.insecure_cookies,
            "endpoints_found":           probe_result.interesting_paths,
            "allowed_methods":           probe_result.allowed_methods,
            "vulnerabilities_confirmed": [
                f.get("title") for f in result.get("findings", [])
                if f.get("severity") in ("CRITICAL", "HIGH")
            ],
            "requests_made": 3 + len(probe_result.interesting_paths),
        })
        result.setdefault("metadata", {}).update({
            "target":               target,
            "base_url":             base_url,
            "tool_used":            "curl + llm_analysis",
            "scan_duration_seconds": duration,
        })

        return result

    # ── Análisis de headers ───────────────────────────────────

    async def _analyze_headers(self, base_url: str) -> HeaderAnalysis:
        """Hace un GET a la URL y analiza los headers de seguridad."""
        try:
            import requests as req
            resp = req.get(
                base_url,
                timeout=10,
                allow_redirects=True,
                verify=False,  # Lab — puede tener cert autofirmado
            )
        except Exception as exc:
            return HeaderAnalysis(error=str(exc))

        headers     = {k.lower(): v for k, v in resp.headers.items()}
        analysis    = HeaderAnalysis(raw_headers=dict(resp.headers), status_code=resp.status_code)

        # Headers de seguridad ausentes
        for header, (severity, description) in _SECURITY_HEADERS.items():
            if header not in headers:
                analysis.missing_security.append({
                    "header":      header,
                    "severity":    severity,
                    "description": description,
                })

        # Information leaks
        for header in _INFO_LEAK_HEADERS:
            if header in headers:
                analysis.info_leaks.append({
                    "header": header,
                    "value":  headers[header],
                })

        # Cookies inseguras
        for cookie in resp.cookies:
            issues: list[str] = []
            if not cookie.secure:
                issues.append("Sin flag Secure")
            if not cookie.has_nonstandard_attr("HttpOnly"):
                issues.append("Sin flag HttpOnly")
            if not cookie.has_nonstandard_attr("SameSite"):
                issues.append("Sin SameSite")
            if issues:
                analysis.insecure_cookies.append({
                    "name":   cookie.name,
                    "issues": issues,
                })

        # CORS
        cors = headers.get("access-control-allow-origin", "")
        if cors == "*":
            analysis.cors_issues.append({
                "header": "Access-Control-Allow-Origin: *",
                "issue":  "Wildcard CORS — cualquier origen puede hacer requests",
            })

        return analysis

    async def _probe_endpoints(self, base_url: str) -> ProbeResult:
        """Detecta métodos HTTP permitidos y rutas interesantes."""
        result = ProbeResult()
        try:
            import requests as req

            # Métodos HTTP permitidos
            resp = req.options(base_url, timeout=5, verify=False)
            allow = resp.headers.get("Allow", "")
            if allow:
                result.allowed_methods = [m.strip() for m in allow.split(",")]

            # Rutas comunes de admin/info
            interesting = [
                "/admin", "/login", "/api", "/swagger", "/actuator",
                "/.env", "/config", "/backup", "/phpmyadmin",
                "/wp-admin", "/api/v1", "/.git/config",
            ]
            for path in interesting:
                try:
                    r = req.get(f"{base_url}{path}", timeout=3, verify=False, allow_redirects=False)
                    if r.status_code not in (404, 410):
                        result.interesting_paths.append(f"{path} [{r.status_code}]")
                except Exception:
                    continue

        except Exception:
            pass

        return result


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _header_to_findings(analysis: HeaderAnalysis) -> list[dict]:
    """Convierte el análisis de headers a hallazgos del formato estándar."""
    findings: list[dict] = []

    for missing in analysis.missing_security:
        findings.append({
            "title":          f"Header de seguridad ausente: {missing['header']}",
            "severity":       missing["severity"],
            "description":    f"{missing['description']}. Header no presente en las respuestas HTTP.",
            "evidence":       f"GET / HTTP/1.1 → Response headers: {missing['header']} ausente",
            "recommendation": f"Agregar header: {missing['header']}",
            "cve":            "CWE-693",
        })

    for leak in analysis.info_leaks:
        findings.append({
            "title":          f"Information leak — header {leak['header']}",
            "severity":       "LOW",
            "description":    f"El header {leak['header']} expone información del servidor.",
            "evidence":       f"{leak['header']}: {leak['value']}",
            "recommendation": f"Eliminar o ocultar el header {leak['header']} en la config del servidor.",
            "cve":            "CWE-200",
        })

    for cookie in analysis.insecure_cookies:
        findings.append({
            "title":          f"Cookie insegura: {cookie['name']}",
            "severity":       "MEDIUM",
            "description":    f"La cookie {cookie['name']} tiene flags de seguridad ausentes.",
            "evidence":       f"Set-Cookie: {cookie['name']}=... Issues: {', '.join(cookie['issues'])}",
            "recommendation": f"Agregar flags: Secure; HttpOnly; SameSite=Strict a la cookie {cookie['name']}.",
            "cve":            "CWE-614",
        })

    for cors in analysis.cors_issues:
        findings.append({
            "title":          "CORS permisivo — Access-Control-Allow-Origin: *",
            "severity":       "MEDIUM",
            "description":    "La aplicación permite requests desde cualquier origen.",
            "evidence":       cors["header"],
            "recommendation": "Restringir CORS a orígenes específicos y conocidos.",
            "cve":            "CWE-346",
        })

    return findings


def _build_base_url(target: str, params: dict) -> str:
    """Construye la URL base desde el target y los puertos disponibles."""
    open_ports = params.get("open_ports", [])
    has_https  = any(p.get("port") in (443, 8443) for p in open_ports)
    protocol   = "https" if has_https else "http"
    return f"{protocol}://{target}"


def _build_prompt(
    target:          str,
    base_url:        str,
    header_analysis: HeaderAnalysis,
    probe_result:    ProbeResult,
    payloads:        list[dict],
    context:         str,
) -> str:
    # Sección de headers
    missing_block = "\n".join(
        f"  ✗ [{h['severity']}] {h['header']} — {h['description']}"
        for h in header_analysis.missing_security
    ) or "  Todos los headers de seguridad presentes."

    leaks_block = "\n".join(
        f"  ! {l['header']}: {l['value']}"
        for l in header_analysis.info_leaks
    ) or "  Sin information leaks detectados."

    cookies_block = "\n".join(
        f"  ! Cookie '{c['name']}': {', '.join(c['issues'])}"
        for c in header_analysis.insecure_cookies
    ) or "  Cookies con flags correctos."

    cors_block = "\n".join(
        f"  ! {c['issue']}" for c in header_analysis.cors_issues
    ) or "  CORS no permisivo."

    # Sección de endpoints
    paths_block = "\n".join(
        f"  {p}" for p in probe_result.interesting_paths
    ) or "  Sin rutas interesantes encontradas."

    methods_block = (
        f"  Métodos permitidos: {', '.join(probe_result.allowed_methods)}"
        if probe_result.allowed_methods else
        "  No se detectaron métodos extra."
    )

    # Payloads disponibles
    payloads_summary = "\n".join(
        f"  [{p.get('type','?')}] {p.get('payload','')[:60]} → {p.get('injection_point','?')}"
        for p in payloads[:10]
    ) or "  Sin payloads generados previamente."

    context_block = f"\nContexto de sesión:\n{context}" if context else ""
    error_block   = f"\n⚠ Error de conexión: {header_analysis.error}" if header_analysis.error else ""

    return f"""
Analiza la seguridad de la aplicación web y genera hallazgos detallados.

Target   : {target}
URL base : {base_url}
HTTP status: {header_analysis.status_code}
{error_block}

Headers de seguridad ausentes:
{missing_block}

Information leaks en headers:
{leaks_block}

Cookies inseguras:
{cookies_block}

CORS:
{cors_block}

Rutas interesantes encontradas:
{paths_block}

{methods_block}

Payloads disponibles (de payload_gen):
{payloads_summary}
{context_block}

Instrucciones:
1. Analiza cada hallazgo con contexto de explotabilidad real.
2. Para las rutas interesantes, determina el riesgo de cada una.
3. Si hay payloads disponibles, describe cómo probarlos en los vectores detectados.
4. Headers ausentes: clasifica por impacto real, no solo por su ausencia.
5. Genera recomendaciones específicas con configuración exacta.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "headers_analyzed":          {},
            "cookies_analyzed":          [],
            "endpoints_found":           [],
            "vulnerabilities_confirmed": [],
            "requests_made":             0,
        },
        "metadata": {"error": reason},
    }
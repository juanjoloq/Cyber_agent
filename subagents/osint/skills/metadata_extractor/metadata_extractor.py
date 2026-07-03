"""
subagents/osint/skills/metadata_extractor/metadata_extractor.py
MetadataExtractorSkill -- extrae metadatos y datos OSINT del target.

Flujo:
    run(params)
      |-- 1. WebMetaCollector.collect()  --> headers y meta tags HTTP
      |-- 2. HarvesterRunner.run()       --> theHarvester si disponible
      |-- 3. _build_prompt()             --> contexto con datos reales
      `-- 4. LLM.generate_json()         --> hallazgos clasificados
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.osint.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")


@dataclass
class WebMeta:
    url:          str
    server:       str = ""
    powered_by:   str = ""
    generator:    str = ""
    headers:      dict = field(default_factory=dict)
    meta_tags:    list[str] = field(default_factory=list)
    robots_txt:   str = ""
    error:        str = ""


@dataclass
class HarvesterData:
    emails:     list[str] = field(default_factory=list)
    hosts:      list[str] = field(default_factory=list)
    ips:        list[str] = field(default_factory=list)
    raw_output: str = ""
    error:      str = ""


class MetadataExtractorSkill:
    """Skill de extraccion de metadatos del subagente osint."""

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("osint_analyst")

    async def run(self, params: dict) -> dict:
        target  = params.get("target", "")
        context = params.get("context", "")

        if not target:
            return _empty_result("No se proporciono target.")

        # 1. Recolectar metadatos web
        collector = WebMetaCollector()
        web_meta  = collector.collect(target)

        # 2. theHarvester si disponible
        harvester      = HarvesterRunner()
        harvester_data = harvester.run(target)

        # 3. Detectar hallazgos deterministas
        auto_findings = _detect_auto_findings(web_meta, harvester_data)

        # 4. LLM genera hallazgos completos
        prompt = _build_prompt(target, web_meta, harvester_data, auto_findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= {"findings": auto_findings, "output": {}, "metadata": {}},
        )

        # Agregar hallazgos automaticos no cubiertos por LLM
        existing = {f.get("title","") for f in result.get("findings", [])}
        for f in auto_findings:
            if f["title"] not in existing:
                result.setdefault("findings", []).append(f)

        # Extraer usernames desde emails
        all_emails   = harvester_data.emails
        all_usernames= list({e.split("@")[0] for e in all_emails if "@" in e})

        # Tecnologias detectadas
        technologies: list[str] = []
        if web_meta.server:
            technologies.append(f"Server: {web_meta.server}")
        if web_meta.powered_by:
            technologies.append(f"X-Powered-By: {web_meta.powered_by}")
        if web_meta.generator:
            technologies.append(f"Generator: {web_meta.generator}")

        result.setdefault("output", {}).update({
            "emails_found":       all_emails,
            "usernames_found":    all_usernames,
            "technologies":       technologies,
            "internal_paths":     _extract_paths(web_meta),
            "documents_analyzed": 0,
            "sources_checked":    _sources_used(harvester_data),
        })
        result.setdefault("metadata", {}).update({
            "target":                 target,
            "theharvester_available": shutil.which("theHarvester") is not None,
            "exiftool_available":     shutil.which("exiftool") is not None,
        })

        return result


# =========================================================
# RECOLECTOR WEB
# =========================================================

class WebMetaCollector:
    """Extrae headers HTTP y meta tags sin LLM."""

    def collect(self, target: str) -> WebMeta:
        # Construir URL base
        if target.startswith("http"):
            base_url = target
        elif "." in target and not target.replace(".", "").isdigit():
            base_url = f"http://{target}"
        else:
            base_url = f"http://{target}"

        meta = WebMeta(url=base_url)

        if not shutil.which("curl"):
            meta.error = "curl no disponible"
            return meta

        # Headers HTTP
        headers_out = _run_cmd(
            ["curl", "-sI", "--max-time", "10", "--location", base_url],
            timeout=15,
        )

        if headers_out:
            for line in headers_out.splitlines():
                lower = line.lower()
                if lower.startswith("server:"):
                    meta.server = line.split(":", 1)[-1].strip()
                elif lower.startswith("x-powered-by:"):
                    meta.powered_by = line.split(":", 1)[-1].strip()
                elif lower.startswith("x-generator:"):
                    meta.generator = line.split(":", 1)[-1].strip()
                # Guardar todos los headers relevantes
                if ":" in line:
                    key, _, val = line.partition(":")
                    meta.headers[key.strip()] = val.strip()

        # Body para meta tags
        body_out = _run_cmd(
            ["curl", "-s", "--max-time", "10", "--location", "-L", base_url],
            timeout=15,
        )

        if body_out:
            # Extraer meta tags
            meta_matches = re.findall(
                r'<meta[^>]+content=["\']([^"\']{5,})["\'][^>]*>',
                body_out, re.IGNORECASE
            )
            meta.meta_tags = meta_matches[:10]

            # Generator en meta tag
            gen_match = re.search(
                r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                body_out, re.IGNORECASE
            )
            if gen_match and not meta.generator:
                meta.generator = gen_match.group(1)

        # robots.txt
        robots_out = _run_cmd(
            ["curl", "-s", "--max-time", "5", f"{base_url}/robots.txt"],
            timeout=10,
        )
        if robots_out and "html" not in robots_out.lower()[:50]:
            meta.robots_txt = robots_out[:500]

        return meta


# =========================================================
# THEHARVESTER
# =========================================================

class HarvesterRunner:
    """Ejecuta theHarvester para OSINT de emails y subdominios. Sin LLM."""

    def run(self, target: str) -> HarvesterData:
        data = HarvesterData()

        # Extraer solo el dominio si es una URL completa
        domain = re.sub(r"https?://", "", target).split("/")[0].split(":")[0]

        if not shutil.which("theHarvester"):
            data.error = "theHarvester no disponible"
            return data

        try:
            proc = subprocess.run(
                [
                    "theHarvester", "-d", domain,
                    "-b", "google,bing,certspotter",
                    "-l", "50",
                ],
                capture_output=True, text=True, timeout=60,
            )
            output = proc.stdout + proc.stderr
            data.raw_output = output[:3000]

            # Extraer emails
            emails = re.findall(
                r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
                output,
            )
            data.emails = list(set(
                e for e in emails
                if domain in e or target.replace("http://","").replace("https://","") in e
            ))

            # Extraer hosts
            for line in output.splitlines():
                line = line.strip()
                if domain in line and not line.startswith("[") and " " not in line:
                    data.hosts.append(line)

        except subprocess.TimeoutExpired:
            data.error = "theHarvester timeout (60s)"
        except Exception as exc:
            data.error = str(exc)

        return data


# =========================================================
# HELPERS
# =========================================================

def _detect_auto_findings(web_meta: WebMeta, harvester: HarvesterData) -> list[dict]:
    findings: list[dict] = []

    # Info leak en headers
    if web_meta.server:
        findings.append({
            "title":          f"Server header expone tecnologia: {web_meta.server}",
            "severity":       "LOW",
            "description":    "El servidor web expone su nombre y version en el header Server.",
            "evidence":       f"Server: {web_meta.server}",
            "recommendation": "Configurar ServerTokens Prod en Apache o server_tokens off en nginx.",
            "cve":            None,
        })

    if web_meta.powered_by:
        findings.append({
            "title":          f"X-Powered-By expone tecnologia: {web_meta.powered_by}",
            "severity":       "LOW",
            "description":    "El header X-Powered-By revela el lenguaje o framework backend.",
            "evidence":       f"X-Powered-By: {web_meta.powered_by}",
            "recommendation": "Eliminar el header X-Powered-By de las respuestas HTTP.",
            "cve":            None,
        })

    # Emails expuestos
    if harvester.emails:
        findings.append({
            "title":          f"{len(harvester.emails)} emails corporativos expuestos publicamente",
            "severity":       "MEDIUM",
            "description":    "Emails encontrados en fuentes publicas facilitan phishing y brute force.",
            "evidence":       ", ".join(harvester.emails[:5]),
            "recommendation": "Implementar SPF/DMARC. Concientizar empleados sobre exposicion.",
            "cve":            None,
        })

    # Disallow en robots.txt puede revelar rutas internas
    if web_meta.robots_txt and "disallow" in web_meta.robots_txt.lower():
        paths = re.findall(r"Disallow:\s*(\S+)", web_meta.robots_txt, re.IGNORECASE)
        if paths:
            findings.append({
                "title":          "robots.txt revela rutas internas",
                "severity":       "LOW",
                "description":    f"robots.txt expone {len(paths)} rutas que debian mantenerse privadas.",
                "evidence":       f"Disallow: {', '.join(paths[:5])}",
                "recommendation": "Revisar que robots.txt no exponga rutas de admin o internas.",
                "cve":            None,
            })

    return findings


def _extract_paths(web_meta: WebMeta) -> list[str]:
    """Extrae rutas internas de metadatos."""
    paths: list[str] = []
    if web_meta.robots_txt:
        found = re.findall(r"(?:Allow|Disallow):\s*(\S+)", web_meta.robots_txt, re.IGNORECASE)
        paths.extend(found)
    return paths


def _sources_used(harvester: HarvesterData) -> list[str]:
    sources = ["curl_headers", "robots.txt"]
    if not harvester.error:
        sources.append("theHarvester(google,bing,certspotter)")
    return sources


def _run_cmd(cmd: list[str], timeout: int = 15) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _build_prompt(
    target:        str,
    web_meta:      WebMeta,
    harvester:     HarvesterData,
    auto_findings: list[dict],
    context:       str,
) -> str:
    headers_block = "\n".join(
        f"  {k}: {v}" for k, v in list(web_meta.headers.items())[:8]
    ) or "  Sin headers recolectados."

    harvester_block = (
        f"  Emails encontrados: {harvester.emails}\n"
        f"  Hosts encontrados:  {harvester.hosts[:5]}"
        if not harvester.error else
        f"  theHarvester no disponible: {harvester.error}"
    )

    robots_block = (
        f"  robots.txt:\n{web_meta.robots_txt[:300]}"
        if web_meta.robots_txt else
        "  robots.txt: no encontrado o vacio"
    )

    auto_block = "\n".join(
        f"  [{f['severity']}] {f['title']}"
        for f in auto_findings
    ) or "  Sin hallazgos automaticos."

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Analiza los metadatos y datos OSINT del target para generar hallazgos de seguridad.

Target: {target}

Headers HTTP:
{headers_block}

Metadatos adicionales:
  Generator: {web_meta.generator or 'no detectado'}
  X-Powered-By: {web_meta.powered_by or 'no detectado'}

{robots_block}

Datos de theHarvester:
{harvester_block}

Hallazgos detectados automaticamente:
{auto_block}
{context_block}

Instrucciones:
1. Tecnologias reveladas en headers ayudan a identificar CVEs especificos.
2. Emails expuestos facilitan ataques de phishing y credential stuffing.
3. Rutas en robots.txt pueden ser objetivo de acceso no autorizado.
4. Patrones de email (nombre.apellido) revelan convencion de usuarios del dominio.
5. theHarvester puede encontrar subdominios adicionales no detectados en dns_enum.
6. Usuarios encontrados pueden ser probados en servicios SSH, VPN, Office 365.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "emails_found": [], "usernames_found": [],
            "technologies": [], "internal_paths": [],
            "documents_analyzed": 0, "sources_checked": [],
        },
        "metadata": {"error": reason},
    }

"""
subagents/hardening/skills/cve_lookup/cve_lookup.py
CVELookupSkill — correlaciona versiones de software con CVEs conocidos.

Flujo:
    run(params)
      ├─ 1. SoftwareExtractor.extract() → lista limpia de (software, versión, puerto)
      ├─ 2. LocalCVEMatcher.match()     → CVEs conocidos del catálogo local (determinista)
      ├─ 3. _build_prompt()             → prompt con versiones + matches locales
      └─ 4. LLM.generate_json()         → correlación completa + explotabilidad
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.hardening.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

@dataclass
class SoftwareEntry:
    name:    str
    version: str
    port:    int
    raw:     str = ""


@dataclass
class LocalCVEMatch:
    software:  str
    version:   str
    cve_id:    str
    cvss:      float
    severity:  str
    title:     str
    fix_version: str
    exploit_available: bool = False
    in_cisa_kev:       bool = False


# ═══════════════════════════════════════════════════════════
# SKILL
# ═══════════════════════════════════════════════════════════

class CVELookupSkill:
    """
    Skill de correlación CVE del subagente hardening.

    Combina un catálogo local de CVEs críticos conocidos (determinista)
    con el LLM para correlación completa y análisis de explotabilidad.
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm     = llm or get_llm()
        self._system  = build_personality("cve_analyst")
        self._matcher = LocalCVEMatcher()

    async def run(self, params: dict) -> dict:
        """
        Busca CVEs para las versiones de software detectadas.

        Args:
            params: Dict con:
                - target (str)
                - open_ports (list[dict]): Con campos port, service, product, version.
                - findings (list[dict]): Hallazgos previos para contexto.
                - context (str)

        Returns:
            Dict con CVEs encontrados por software, severidad y remediación.
        """
        target     = params.get("target", "")
        open_ports = params.get("open_ports", [])
        findings   = params.get("findings", [])
        context    = params.get("context", "")

        if not target:
            return _empty_result("No se proporcionó target.")

        # 1. Extraer entradas de software con versión
        extractor = SoftwareExtractor()
        software  = extractor.extract(open_ports)

        if not software:
            return _empty_result("No se detectaron versiones de software para analizar.")

        # 2. Coincidencias en el catálogo local
        local_matches = self._matcher.match(software)

        # 3. LLM hace la correlación completa
        prompt = _build_prompt(target, software, local_matches, findings, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retornó JSON válido."),
        )

        # Agregar matches locales que el LLM pudo omitir
        existing_cves = {f.get("cve", "") for f in result.get("findings", [])}
        for match in local_matches:
            if match.cve_id not in existing_cves:
                result.setdefault("findings", []).append({
                    "title":          f"{match.software} {match.version} — {match.cve_id}: {match.title}",
                    "severity":       match.severity,
                    "description":    f"CVE confirmado en catálogo local. CVSS: {match.cvss}.",
                    "evidence":       f"Versión detectada: {match.software} {match.version} — vulnerable hasta {match.fix_version}",
                    "recommendation": f"Actualizar {match.software} a versión {match.fix_version} o superior.",
                    "cve":            match.cve_id,
                })

        # Calcular métricas del output
        all_findings  = result.get("findings", [])
        critical_cves = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
        exploit_count = sum(1 for m in local_matches if m.exploit_available)
        kev_count     = sum(1 for m in local_matches if m.in_cisa_kev)

        result.setdefault("output", {}).update({
            "total_cves_found":  len(all_findings),
            "critical_cves":     critical_cves,
            "exploit_available": exploit_count,
            "in_cisa_kev":       kev_count,
        })
        result.setdefault("metadata", {}).update({
            "target":            target,
            "versions_analyzed": len(software),
            "lookup_method":     "local_catalog + llm_knowledge_base",
        })

        return result


# ═══════════════════════════════════════════════════════════
# EXTRACTOR DE SOFTWARE
# ═══════════════════════════════════════════════════════════

class SoftwareExtractor:
    """Extrae entradas de software con versión desde los puertos abiertos."""

    def extract(self, open_ports: list[dict]) -> list[SoftwareEntry]:
        entries: list[SoftwareEntry] = []
        for p in open_ports:
            version = (p.get("version") or "").strip()
            product = (p.get("product") or "").strip()
            service = (p.get("service") or "").strip()
            port    = p.get("port", 0)

            if not product and not version:
                continue

            name = product or service
            if version:
                raw = f"{name} {version}"
            else:
                raw = name

            entries.append(SoftwareEntry(
                name    = name,
                version = version,
                port    = port,
                raw     = raw,
            ))
        return entries


# ═══════════════════════════════════════════════════════════
# CATÁLOGO LOCAL DE CVEs CRÍTICOS
# ═══════════════════════════════════════════════════════════

class LocalCVEMatcher:
    """
    Catálogo local de CVEs críticos y de alto impacto.
    Cubre los software más comunes en infraestructura expuesta.
    Determinista — sin LLM.
    """

    def match(self, software: list[SoftwareEntry]) -> list[LocalCVEMatch]:
        matches: list[LocalCVEMatch] = []
        for entry in software:
            name_lower    = entry.name.lower()
            version_lower = entry.version.lower()

            for catalog_entry in _CVE_CATALOG:
                if not any(kw in name_lower for kw in catalog_entry["keywords"]):
                    continue
                if not entry.version:
                    continue
                if self._version_in_range(entry.version, catalog_entry["affected_range"]):
                    matches.append(LocalCVEMatch(
                        software          = entry.name,
                        version           = entry.version,
                        cve_id            = catalog_entry["cve_id"],
                        cvss              = catalog_entry["cvss"],
                        severity          = catalog_entry["severity"],
                        title             = catalog_entry["title"],
                        fix_version       = catalog_entry["fix_version"],
                        exploit_available = catalog_entry.get("exploit_available", False),
                        in_cisa_kev       = catalog_entry.get("in_cisa_kev", False),
                    ))
        return matches

    @staticmethod
    def _version_in_range(version: str, affected_range: str) -> bool:
        """
        Comprueba si version está dentro del rango afectado.
        Soporta: "< 9.3p2", "<= 8.9", ">= 2.0, < 2.4.50"
        """
        try:
            parts = [p.strip() for p in affected_range.split(",")]
            ver_nums = _parse_version(version)

            for part in parts:
                match = re.match(r"([<>]=?)\s*([\d.p]+)", part)
                if not match:
                    continue
                op    = match.group(1)
                bound = _parse_version(match.group(2))

                if op == "<"  and not (ver_nums < bound):  return False
                if op == "<=" and not (ver_nums <= bound): return False
                if op == ">"  and not (ver_nums > bound):  return False
                if op == ">=" and not (ver_nums >= bound): return False

            return True
        except Exception:
            return False


def _parse_version(v: str) -> tuple:
    """Convierte '8.2p1' → (8, 2, 1) para comparación."""
    v = v.replace("p", ".").replace("-", ".")
    parts = re.findall(r"\d+", v)
    return tuple(int(x) for x in parts[:4])


# ═══════════════════════════════════════════════════════════
# CATÁLOGO CVE — Software comunes en infraestructura expuesta
# ═══════════════════════════════════════════════════════════

_CVE_CATALOG: list[dict] = [
    # ── OpenSSH ──────────────────────────────────────────────
    {
        "keywords": ["openssh", "ssh"],
        "cve_id": "CVE-2023-38408",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "OpenSSH ssh-agent RCE via malicious PKCS#11 provider",
        "affected_range": "< 9.3",
        "fix_version": "9.3p2",
        "exploit_available": True, "in_cisa_kev": False,
    },
    {
        "keywords": ["openssh", "ssh"],
        "cve_id": "CVE-2024-6387",
        "cvss": 8.1, "severity": "HIGH",
        "title": "OpenSSH regreSSHion — race condition in signal handler (RCE)",
        "affected_range": "< 9.8",
        "fix_version": "9.8p1",
        "exploit_available": True, "in_cisa_kev": True,
    },
    {
        "keywords": ["openssh", "ssh"],
        "cve_id": "CVE-2021-41617",
        "cvss": 7.0, "severity": "HIGH",
        "title": "OpenSSH privilege escalation via AuthorizedKeysCommand",
        "affected_range": "< 8.8",
        "fix_version": "8.8p1",
        "exploit_available": False, "in_cisa_kev": False,
    },
    {
        "keywords": ["openssh", "ssh"],
        "cve_id": "CVE-2023-48795",
        "cvss": 5.9, "severity": "MEDIUM",
        "title": "Terrapin Attack — SSH prefix truncation via ChaCha20-Poly1305",
        "affected_range": "< 9.6",
        "fix_version": "9.6p1",
        "exploit_available": True, "in_cisa_kev": False,
    },
    # ── Apache HTTP ───────────────────────────────────────────
    {
        "keywords": ["apache", "httpd", "http"],
        "cve_id": "CVE-2021-41773",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "Apache HTTP Server path traversal and RCE",
        "affected_range": ">= 2.4.49, <= 2.4.49",
        "fix_version": "2.4.50",
        "exploit_available": True, "in_cisa_kev": True,
    },
    {
        "keywords": ["apache", "httpd", "http"],
        "cve_id": "CVE-2021-42013",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "Apache HTTP Server path traversal RCE (bypass of CVE-2021-41773 fix)",
        "affected_range": ">= 2.4.49, <= 2.4.50",
        "fix_version": "2.4.51",
        "exploit_available": True, "in_cisa_kev": True,
    },
    {
        "keywords": ["apache", "httpd"],
        "cve_id": "CVE-2022-31813",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "Apache HTTP Server mod_proxy SSRF and authentication bypass",
        "affected_range": "< 2.4.55",
        "fix_version": "2.4.55",
        "exploit_available": False, "in_cisa_kev": False,
    },
    # ── MySQL ─────────────────────────────────────────────────
    {
        "keywords": ["mysql", "mariadb"],
        "cve_id": "CVE-2021-2307",
        "cvss": 7.1, "severity": "HIGH",
        "title": "MySQL Server privilege escalation via file system access",
        "affected_range": "< 8.0.24",
        "fix_version": "8.0.24",
        "exploit_available": False, "in_cisa_kev": False,
    },
    {
        "keywords": ["mysql"],
        "cve_id": "CVE-2022-21824",
        "cvss": 7.5, "severity": "HIGH",
        "title": "MySQL 5.7 prototype pollution leading to denial of service",
        "affected_range": ">= 5.7.0, < 5.7.37",
        "fix_version": "5.7.37",
        "exploit_available": False, "in_cisa_kev": False,
    },
    # ── Redis ─────────────────────────────────────────────────
    {
        "keywords": ["redis"],
        "cve_id": "CVE-2022-0543",
        "cvss": 10.0, "severity": "CRITICAL",
        "title": "Redis Lua sandbox escape — RCE via Lua bytecode",
        "affected_range": "< 6.2.6",
        "fix_version": "6.2.6",
        "exploit_available": True, "in_cisa_kev": True,
    },
    {
        "keywords": ["redis"],
        "cve_id": "CVE-2023-41056",
        "cvss": 8.8, "severity": "HIGH",
        "title": "Redis heap overflow in integer overflow handling",
        "affected_range": "< 7.2.4",
        "fix_version": "7.2.4",
        "exploit_available": False, "in_cisa_kev": False,
    },
    # ── nginx ─────────────────────────────────────────────────
    {
        "keywords": ["nginx"],
        "cve_id": "CVE-2021-23017",
        "cvss": 7.7, "severity": "HIGH",
        "title": "nginx DNS resolver off-by-one heap write",
        "affected_range": "< 1.21.0",
        "fix_version": "1.21.0",
        "exploit_available": False, "in_cisa_kev": False,
    },
    # ── OpenSSL ───────────────────────────────────────────────
    {
        "keywords": ["openssl"],
        "cve_id": "CVE-2022-0778",
        "cvss": 7.5, "severity": "HIGH",
        "title": "OpenSSL infinite loop in BN_mod_sqrt() — DoS",
        "affected_range": "< 3.0.2",
        "fix_version": "3.0.2",
        "exploit_available": False, "in_cisa_kev": False,
    },
    {
        "keywords": ["openssl"],
        "cve_id": "CVE-2022-3602",
        "cvss": 7.5, "severity": "HIGH",
        "title": "OpenSSL X.509 certificate buffer overflow",
        "affected_range": ">= 3.0.0, < 3.0.7",
        "fix_version": "3.0.7",
        "exploit_available": False, "in_cisa_kev": False,
    },
    # ── PHP ───────────────────────────────────────────────────
    {
        "keywords": ["php"],
        "cve_id": "CVE-2024-4577",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "PHP CGI argument injection on Windows — RCE",
        "affected_range": "< 8.3.8",
        "fix_version": "8.3.8",
        "exploit_available": True, "in_cisa_kev": True,
    },
    # ── Tomcat ────────────────────────────────────────────────
    {
        "keywords": ["tomcat"],
        "cve_id": "CVE-2025-24813",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "Apache Tomcat partial PUT RCE",
        "affected_range": "< 11.0.3",
        "fix_version": "11.0.3",
        "exploit_available": True, "in_cisa_kev": True,
    },
    {
        "keywords": ["tomcat"],
        "cve_id": "CVE-2020-1938",
        "cvss": 9.8, "severity": "CRITICAL",
        "title": "Apache Tomcat Ghostcat — AJP file read/include RCE",
        "affected_range": "< 9.0.31",
        "fix_version": "9.0.31",
        "exploit_available": True, "in_cisa_kev": True,
    },
]


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_prompt(
    target:        str,
    software:      list[SoftwareEntry],
    local_matches: list[LocalCVEMatch],
    findings:      list[dict],
    context:       str,
) -> str:
    software_block = "\n".join(
        f"  - Puerto {s.port}: {s.name} {s.version}"
        for s in software
    ) or "  Sin versiones detectadas."

    local_block = "\n".join(
        f"  [{m.severity}] {m.cve_id} en {m.software} {m.version} "
        f"(CVSS: {m.cvss}, exploit: {'sí' if m.exploit_available else 'no'}, "
        f"CISA KEV: {'sí' if m.in_cisa_kev else 'no'}) → fix: {m.fix_version}"
        for m in local_matches
    ) or "  Sin coincidencias en catálogo local."

    findings_block = "\n".join(
        f"  [{f.get('severity','?')}] {f.get('title','')}"
        for f in findings[:8]
    ) or "  Sin hallazgos previos."

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Correlaciona las versiones de software detectadas con CVEs conocidos.

Target: {target}

Software detectado con versiones:
{software_block}

CVEs ya identificados en catálogo local:
{local_block}

Hallazgos previos de la sesión:
{findings_block}
{context_block}

Instrucciones:
1. Para cada software, busca CVEs adicionales no cubiertos por el catálogo local.
2. Confirma que cada CVE aplica a la versión exacta detectada — incluye el rango afectado.
3. Evalúa si existe exploit público conocido o está en CISA KEV.
4. Ordena: CRITICAL con exploit en CISA KEV primero.
5. Para cada CVE incluye la versión exacta que resuelve el problema.
6. NO inventes CVEs — solo reporta los que puedas confirmar con la versión detectada.

Genera el JSON siguiendo exactamente el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "software_analyzed": [],
            "total_cves_found":  0,
            "critical_cves":     0,
            "exploit_available": 0,
            "in_cisa_kev":       0,
        },
        "metadata": {"error": reason},
    }
"""
subagents/osint/skills/subdomain_finder/subdomain_finder.py
SubdomainFinderSkill -- enumeracion de subdominios activos.

Flujo:
    run(params)
      |-- 1. CRTShLookup.lookup()      --> subdominios desde crt.sh (HTTP pasivo)
      |-- 2. SubfinderRunner.run()     --> subfinder si disponible
      |-- 3. ActiveVerifier.verify()   --> verifica resolucion activa
      |-- 4. RiskClassifier.classify() --> clasifica por riesgo (determinista)
      `-- 5. LLM.generate_json()       --> hallazgos con contexto
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from subagents.osint.personalities import build_personality


_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")

# Subdominios de alto riesgo por prefijo
_HIGH_RISK_PREFIXES = {
    "admin", "administrator", "jenkins", "ci", "cd", "grafana",
    "kibana", "prometheus", "gitlab", "github", "bitbucket",
    "vpn", "ssh", "ftp", "sftp", "smtp", "mail-admin",
}
_MEDIUM_RISK_PREFIXES = {
    "dev", "develop", "development", "staging", "stage", "test",
    "qa", "uat", "preprod", "api", "api-dev", "api-staging",
    "jira", "confluence", "wiki", "intranet", "internal",
}


@dataclass
class SubdomainResult:
    subdomain:  str
    ip:         str = ""
    active:     bool = False
    risk_level: str = "INFO"
    source:     str = ""


class SubdomainFinderSkill:
    """Skill de enumeracion de subdominios del subagente osint."""

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("osint_analyst")

    async def run(self, params: dict) -> dict:
        target  = params.get("target", "")
        context = params.get("context", "")

        if not target:
            return _empty_result("No se proporciono target.")

        # Si es una IP no hacer busqueda de subdominios
        if _is_ip(target):
            return _empty_result(f"{target} es una IP, no un dominio.")

        # 1. Buscar en crt.sh (pasivo, sin tocar el target)
        crtsh    = CRTShLookup()
        raw_subs = crtsh.lookup(target)

        # 2. subfinder si esta disponible
        subfinder = SubfinderRunner()
        sf_subs   = subfinder.run(target)

        # Combinar y deduplicar
        all_subs = list(set(raw_subs + sf_subs))

        # 3. Verificar resolucion activa (max 20 para no tardar demasiado)
        verifier = ActiveVerifier()
        results  = verifier.verify(all_subs[:20])

        # 4. Clasificar por riesgo
        classifier = RiskClassifier()
        for r in results:
            r.risk_level = classifier.classify(r.subdomain)

        active      = [r for r in results if r.active]
        high_risk   = [r for r in active if r.risk_level in ("CRITICAL", "HIGH")]

        # 5. LLM genera hallazgos
        prompt = _build_prompt(target, results, active, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _auto_findings(target, results),
        )

        # Garantizar hallazgos automaticos de alto riesgo
        existing = {f.get("title","") for f in result.get("findings", [])}
        for r in high_risk:
            title = f"Subdominio de alto riesgo activo: {r.subdomain}"
            if title not in existing:
                result.setdefault("findings", []).append({
                    "title":          title,
                    "severity":       r.risk_level,
                    "description":    f"Subdominio {r.subdomain} esta activo y es de alto riesgo.",
                    "evidence":       f"{r.subdomain} resuelve a {r.ip} (fuente: {r.source})",
                    "recommendation": f"Revisar acceso a {r.subdomain}. Restringir por IP o VPN si es admin/CI/CD.",
                    "cve":            None,
                })

        result.setdefault("output", {}).update({
            "domain":              target,
            "subdomains_found":    [r.subdomain for r in results],
            "active_subdomains":   [r.subdomain for r in active],
            "high_risk_subdomains":[r.subdomain for r in high_risk],
            "total_found":         len(results),
        })
        result.setdefault("metadata", {}).update({
            "target":             target,
            "technique":          "crt.sh" + (" + subfinder" if sf_subs else ""),
            "subdomains_checked": len(results),
        })

        return result


# =========================================================
# LOOKUP EN CRT.SH
# =========================================================

class CRTShLookup:
    """Busca subdominios en crt.sh usando la API publica. Sin LLM."""

    def lookup(self, domain: str) -> list[str]:
        try:
            import urllib.request
            import json as jsonlib
            url  = f"https://crt.sh/?q=%.{domain}&output=json"
            req  = urllib.request.Request(url, headers={"User-Agent": "cyber_agent/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = jsonlib.loads(resp.read().decode())
            subs: set[str] = set()
            for entry in data:
                name = entry.get("name_value", "")
                for sub in name.splitlines():
                    sub = sub.strip().lstrip("*.")
                    if sub.endswith(f".{domain}") or sub == domain:
                        subs.add(sub)
            return list(subs)
        except Exception:
            return []


# =========================================================
# SUBFINDER
# =========================================================

class SubfinderRunner:
    """Ejecuta subfinder si esta disponible. Sin LLM."""

    def run(self, domain: str) -> list[str]:
        if not shutil.which("subfinder"):
            return []
        try:
            proc = subprocess.run(
                ["subfinder", "-d", domain, "-silent"],
                capture_output=True, text=True, timeout=60,
            )
            return [l.strip() for l in proc.stdout.splitlines() if l.strip()]
        except Exception:
            return []


# =========================================================
# VERIFICADOR ACTIVO
# =========================================================

class ActiveVerifier:
    """Verifica que los subdominios resuelven activamente. Sin LLM."""

    def verify(self, subdomains: list[str]) -> list[SubdomainResult]:
        results: list[SubdomainResult] = []
        for sub in subdomains:
            try:
                ip = socket.gethostbyname(sub)
                results.append(SubdomainResult(
                    subdomain = sub,
                    ip        = ip,
                    active    = True,
                    source    = "crt.sh+verified",
                ))
            except socket.gaierror:
                results.append(SubdomainResult(
                    subdomain = sub,
                    active    = False,
                    source    = "crt.sh+unresolved",
                ))
        return results


# =========================================================
# CLASIFICADOR DE RIESGO
# =========================================================

class RiskClassifier:
    """Clasifica subdominios por nivel de riesgo segun prefijo. Sin LLM."""

    def classify(self, subdomain: str) -> str:
        prefix = subdomain.split(".")[0].lower()
        if prefix in _HIGH_RISK_PREFIXES:
            return "HIGH"
        if prefix in _MEDIUM_RISK_PREFIXES:
            return "MEDIUM"
        return "INFO"


# =========================================================
# HELPERS
# =========================================================

def _is_ip(target: str) -> bool:
    try:
        socket.inet_aton(target)
        return True
    except socket.error:
        return False


def _auto_findings(target: str, results: list[SubdomainResult]) -> dict:
    findings = []
    for r in results:
        if r.active and r.risk_level in ("HIGH", "CRITICAL"):
            findings.append({
                "title":          f"Subdominio de alto riesgo activo: {r.subdomain}",
                "severity":       r.risk_level,
                "description":    f"Subdominio activo con prefijo de alto riesgo.",
                "evidence":       f"{r.subdomain} -> {r.ip}",
                "recommendation": "Verificar acceso y restringir si es servicio interno.",
                "cve":            None,
            })
    return {"findings": findings, "output": {}, "metadata": {}}


def _build_prompt(
    target:  str,
    results: list[SubdomainResult],
    active:  list[SubdomainResult],
    context: str,
) -> str:
    active_block = "\n".join(
        f"  [{r.risk_level}] {r.subdomain} -> {r.ip}"
        for r in active[:15]
    ) or "  Sin subdominios activos encontrados."

    inactive_block = "\n".join(
        f"  {r.subdomain} (no resuelve)"
        for r in results if not r.active
    )[:300] or "  Todos los subdominios encontrados resuelven activamente."

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Analiza los subdominios encontrados del target y genera hallazgos de seguridad.

Target: {target}
Total encontrados: {len(results)} | Activos: {len(active)}

Subdominios activos:
{active_block}

Subdominios historicos (no resuelven actualmente):
{inactive_block}
{context_block}

Instrucciones:
1. admin.*, jenkins.*, grafana.*, kibana.* expuestos son siempre HIGH.
2. dev.*, staging.* sin hardening son MEDIUM.
3. api.* puede tener endpoints sin autenticacion -- MEDIUM.
4. Subdominios historicos son INFO pero pueden reactivarse (subdomain takeover).
5. Correlaciona IPs de subdominios con los encontrados en port_scan.
6. Si un subdominio resuelve a la misma IP que el target principal es INFO.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "domain": "", "subdomains_found": [],
            "active_subdomains": [], "high_risk_subdomains": [],
            "total_found": 0,
        },
        "metadata": {"error": reason},
    }
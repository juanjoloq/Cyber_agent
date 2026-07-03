"""
subagents/osint/skills/dns_enum/dns_enum.py
DNSEnumSkill -- enumeracion de registros DNS del target.

Flujo:
    run(params)
      |-- 1. DNSResolver.resolve()   --> registros reales con dig (determinista)
      |-- 2. SecurityChecker.check() --> SPF, DMARC, zone transfer (determinista)
      |-- 3. _build_prompt()         --> contexto con registros reales
      `-- 4. LLM.generate_json()     --> hallazgos clasificados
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
class DNSRecords:
    domain:        str
    a_records:     list[str] = field(default_factory=list)
    mx_records:    list[str] = field(default_factory=list)
    ns_records:    list[str] = field(default_factory=list)
    txt_records:   list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    spf:           str = ""
    dmarc:         str = ""
    zone_transfer: bool = False
    raw_output:    str = ""
    error:         str = ""


class DNSEnumSkill:
    """Skill de enumeracion DNS del subagente osint."""

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._system = build_personality("osint_analyst")

    async def run(self, params: dict) -> dict:
        target  = params.get("target", "")
        context = params.get("context", "")

        if not target:
            return _empty_result("No se proporciono target.")

        # 1. Resolver registros DNS reales
        resolver = DNSResolver()
        records  = resolver.resolve(target)

        # 2. Verificar configuraciones de seguridad
        checker   = SecurityChecker()
        sec_issues= checker.check(records, target)

        # 3. LLM clasifica hallazgos
        prompt = _build_prompt(target, records, sec_issues, context)
        result = self._llm.generate_json(
            prompt,
            system  = self._system,
            fallback= _empty_result("LLM no retorno JSON valido."),
        )

        # Agregar hallazgos deterministas de seguridad
        existing = {f.get("title","") for f in result.get("findings", [])}
        for issue in sec_issues:
            if issue["title"] not in existing:
                result.setdefault("findings", []).append(issue)

        result.setdefault("output", {}).update({
            "domain":        records.domain,
            "a_records":     records.a_records,
            "mx_records":    records.mx_records,
            "ns_records":    records.ns_records,
            "txt_records":   records.txt_records,
            "spf":           records.spf,
            "dmarc":         records.dmarc,
            "zone_transfer": records.zone_transfer,
            "nameservers":   records.ns_records,
        })
        result.setdefault("metadata", {}).update({
            "target":        target,
            "dig_available": shutil.which("dig") is not None,
            "resolver_used": "dig" if shutil.which("dig") else "system",
        })

        return result


class DNSResolver:
    """Ejecuta consultas DNS reales con dig. Sin LLM."""

    def resolve(self, target: str) -> DNSRecords:
        records = DNSRecords(domain=target)

        if not shutil.which("dig"):
            # Intentar con nslookup como fallback
            out = _run(["nslookup", target], timeout=10)
            records.raw_output = out
            records.error = "dig no disponible, uso nslookup"
            # Extraer IPs basicas
            for line in out.splitlines():
                if "Address:" in line and "#" not in line:
                    ip = line.split("Address:")[-1].strip()
                    if ip:
                        records.a_records.append(ip)
            return records

        all_output = []

        # Registros A
        out = _run(["dig", "+short", target, "A"], timeout=10)
        records.a_records = [l.strip() for l in out.splitlines() if l.strip()]
        all_output.append(f"A: {out}")

        # MX
        out = _run(["dig", "+short", target, "MX"], timeout=10)
        records.mx_records = [l.strip() for l in out.splitlines() if l.strip()]
        all_output.append(f"MX: {out}")

        # NS
        out = _run(["dig", "+short", target, "NS"], timeout=10)
        records.ns_records = [l.strip() for l in out.splitlines() if l.strip()]
        all_output.append(f"NS: {out}")

        # TXT
        out = _run(["dig", "+short", target, "TXT"], timeout=10)
        records.txt_records = [l.strip() for l in out.splitlines() if l.strip()]
        all_output.append(f"TXT: {out}")

        # SPF desde TXT
        for txt in records.txt_records:
            if "v=spf1" in txt.lower():
                records.spf = txt
                break

        # DMARC
        dmarc_out = _run(["dig", "+short", f"_dmarc.{target}", "TXT"], timeout=10)
        if dmarc_out.strip():
            records.dmarc = dmarc_out.strip()
        all_output.append(f"DMARC: {dmarc_out}")

        # Zone transfer (AXFR) contra cada NS
        for ns in records.ns_records[:2]:
            axfr_out = _run(["dig", "AXFR", target, f"@{ns.rstrip('.')}"], timeout=15)
            if axfr_out and "Transfer failed" not in axfr_out and "timed out" not in axfr_out:
                if target in axfr_out and "SOA" in axfr_out:
                    records.zone_transfer = True
                    all_output.append(f"AXFR exitoso contra {ns}: {axfr_out[:300]}")
                    break

        records.raw_output = "\n".join(all_output)
        return records


class SecurityChecker:
    """Detecta configuraciones DNS inseguras. Sin LLM."""

    def check(self, records: DNSRecords, target: str) -> list[dict]:
        issues: list[dict] = []

        if records.zone_transfer:
            issues.append({
                "title":          "Zone transfer (AXFR) habilitado",
                "severity":       "HIGH",
                "description":    "El servidor DNS permite transferencia de zona completa sin autenticacion.",
                "evidence":       f"AXFR exitoso en {target}",
                "recommendation": "Restringir AXFR solo a IPs de servidores DNS secundarios autorizados.",
                "cve":            None,
            })

        if not records.spf:
            issues.append({
                "title":          "Registro SPF ausente",
                "severity":       "LOW",
                "description":    "Sin SPF cualquier servidor puede enviar emails en nombre del dominio.",
                "evidence":       f"dig TXT {target} no retorno registro v=spf1",
                "recommendation": "Agregar registro TXT: v=spf1 include:_spf.dominio.com ~all",
                "cve":            None,
            })

        if not records.dmarc:
            issues.append({
                "title":          "Registro DMARC ausente",
                "severity":       "LOW",
                "description":    "Sin DMARC no hay politica de autenticacion de email definida.",
                "evidence":       f"dig TXT _dmarc.{target} no retorno registros",
                "recommendation": "Agregar registro TXT en _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@dominio.com",
                "cve":            None,
            })

        # Revisar TXT por tokens o credenciales
        for txt in records.txt_records:
            if re.search(r"(password|token|key|secret|api)[=:]\s*\w{8,}", txt, re.IGNORECASE):
                issues.append({
                    "title":          "Posible credencial en registro TXT",
                    "severity":       "CRITICAL",
                    "description":    "Registro TXT contiene lo que parece una credencial o token.",
                    "evidence":       txt[:200],
                    "recommendation": "Eliminar datos sensibles de registros DNS publicos inmediatamente.",
                    "cve":            None,
                })

        return issues


def _run(cmd: list[str], timeout: int = 15) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (proc.stdout + proc.stderr).strip()
    except Exception as exc:
        return str(exc)


def _build_prompt(
    target:     str,
    records:    DNSRecords,
    sec_issues: list[dict],
    context:    str,
) -> str:
    dns_block = "\n".join([
        f"  A:     {records.a_records}",
        f"  MX:    {records.mx_records}",
        f"  NS:    {records.ns_records}",
        f"  TXT:   {records.txt_records[:3]}",
        f"  SPF:   {records.spf or 'AUSENTE'}",
        f"  DMARC: {records.dmarc or 'AUSENTE'}",
        f"  Zone Transfer: {'HABILITADO' if records.zone_transfer else 'no'}",
    ])

    issues_block = "\n".join(
        f"  [{i['severity']}] {i['title']}"
        for i in sec_issues
    ) or "  Sin problemas de seguridad detectados automaticamente."

    context_block = f"\nContexto:\n{context}" if context else ""

    return f"""
Analiza los registros DNS del target y genera hallazgos de seguridad.

Target: {target}

Registros DNS encontrados:
{dns_block}

Problemas de seguridad detectados automaticamente:
{issues_block}
{context_block}

Instrucciones:
1. Evalua los nameservers — revelan proveedor de hosting e infraestructura.
2. MX records revelan proveedor de email (Google Workspace, Office 365, etc.).
3. TXT records pueden contener verificaciones de servicios externos.
4. SPF y DMARC ausentes facilitan phishing con el dominio de la empresa.
5. Si hay registros A multiples, puede indicar balanceador de carga o CDN.
6. Correlaciona IPs de registros A con los puertos escaneados en pentest.

Genera el JSON siguiendo el formato del SKILL.md.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "domain": "", "a_records": [], "mx_records": [],
            "ns_records": [], "txt_records": [], "spf": "",
            "dmarc": "", "zone_transfer": False, "nameservers": [],
        },
        "metadata": {"error": reason},
    }
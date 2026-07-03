"""
skills/recon/recon.py
ReconSkill — reconocimiento pasivo y activo del target.

Carga SKILL.md como system prompt base y combina:
  - NmapRunner (tool determinista) para puertos y servicios reales.
  - LLM para interpretar resultados y generar hallazgos estructurados.

Es el primer skill del pipeline — su output alimenta todos los demás.
"""

from __future__ import annotations

import json
from pathlib import Path

from services.llm.factory import BaseLLM, get_llm
from tools.nmap_runner import NmapRunner, NmapResult


# ── Carga del SKILL.md ────────────────────────────────────────
_SKILL_MD = (Path(__file__).parent / "SKILL.md").read_text(encoding="utf-8")


class ReconSkill:
    """
    Skill de reconocimiento del agente principal.

    Flujo:
        run(params)
          ├─ 1. NmapRunner.scan()          → puertos y servicios reales
          ├─ 2. _build_prompt()            → combina SKILL.md + nmap output
          └─ 3. LLM.generate_json()        → hallazgos estructurados
    """

    def __init__(self, llm: BaseLLM | None = None) -> None:
        self._llm    = llm or get_llm()
        self._nmap   = NmapRunner(timeout=120)

    async def run(self, params: dict) -> dict:
        """
        Ejecuta el reconocimiento sobre el target.

        Args:
            params: Dict con al menos {"target": "ip_o_dominio"}.
                    Opcional: {"profile": "fast|default|full|stealth"}

        Returns:
            Dict con findings, output estructurado y metadata.
        """
        target  = params.get("target", "")
        profile = params.get("profile", "default")

        if not target:
            return _empty_result("No se proporcionó target.")

        # 1. Escaneo real con nmap
        nmap_result = self._run_nmap(target, profile)

        # 2. Construir prompt con resultados reales
        prompt = _build_prompt(target, nmap_result)

        # 3. LLM interpreta y genera hallazgos estructurados
        result = self._llm.generate_json(
            prompt,
            system=_SKILL_MD,
            fallback=_empty_result("LLM no retornó JSON válido."),
        )

        # 4. Agregar findings de nmap que el LLM pudo haber omitido
        nmap_findings = nmap_result.to_findings_dict() if nmap_result.success else []
        existing_titles = {f.get("title", "") for f in result.get("findings", [])}
        for f in nmap_findings:
            if f["title"] not in existing_titles:
                result.setdefault("findings", []).append(f)

        # 5. Enriquecer metadata con datos reales
        result.setdefault("metadata", {}).update({
            "scan_duration_seconds": nmap_result.scan_time,
            "tool_used":             "nmap" if nmap_result.success else "llm_only",
            "target":                target,
            "nmap_available":        self._nmap.is_available(),
            "open_ports_count":      len(nmap_result.all_open_ports()) if nmap_result.success else 0,
        })

        return result

    def _run_nmap(self, target: str, profile: str) -> NmapResult:
        """
        Ejecuta nmap si está disponible.
        Si no, retorna un NmapResult vacío para que el LLM tome el control.
        """
        if not self._nmap.is_available():
            return NmapResult(
                target=target,
                command="",
                raw_xml="",
                error="nmap no disponible — usando análisis LLM.",
            )
        return self._nmap.scan(target, profile=profile)


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _build_prompt(target: str, nmap_result: NmapResult) -> str:
    """
    Construye el prompt para el LLM combinando el target
    y los resultados reales de nmap.
    """
    if nmap_result.success and nmap_result.hosts:
        host   = nmap_result.hosts[0]
        ports  = "\n".join(f"  {s}" for s in host.open_ports)
        os_info= f"OS detectado: {host.os_guess}" if host.os_guess else ""
        nmap_section = (
            f"Resultados reales de nmap sobre {target}:\n"
            f"Host: {host.ip} ({host.hostname or 'sin hostname'})\n"
            f"{os_info}\n"
            f"Puertos abiertos:\n{ports or '  Ninguno detectado'}\n"
        )
    elif nmap_result.error:
        nmap_section = (
            f"nmap no pudo completar el escaneo: {nmap_result.error}\n"
            f"Genera los hallazgos basándote en análisis general del target.\n"
        )
    else:
        nmap_section = f"No se obtuvieron resultados de nmap para {target}.\n"

    return f"""
Ejecuta el skill de reconocimiento (recon) sobre el siguiente target.

Target: {target}

{nmap_section}

Basándote en la información anterior, genera el JSON de respuesta
siguiendo exactamente el formato definido en el SKILL.md.

Instrucciones adicionales:
- Clasifica cada puerto abierto como hallazgo con la severidad correcta.
- Si detectas versiones antiguas de software, búscalas como hallazgos MEDIUM o HIGH.
- Incluye en output.open_ports todos los puertos encontrados.
- No inventes puertos ni servicios que no aparezcan en los resultados de nmap.
""".strip()


def _empty_result(reason: str = "") -> dict:
    return {
        "findings": [],
        "output": {
            "open_ports":   [],
            "subdomains":   [],
            "dns_records":  {},
            "emails_found": [],
            "os_guess":     "",
        },
        "metadata": {"error": reason},
    }
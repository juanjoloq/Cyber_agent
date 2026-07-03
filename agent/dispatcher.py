"""
agent/dispatcher.py
StepDispatcher — despacha cada paso del plan al subagente correspondiente.

Prioridad de resolución para cada (subagent, skill):
  1. Handler registrado manualmente via register()  → subagente real implementado
  2. Skill nativo del agente principal              → skills/ del agente principal
  3. Fallback LLM                                  → simulación via prompt
"""

from __future__ import annotations

from typing import Callable, Awaitable

from agent.router import PlanStep
from services.llm.factory import BaseLLM
from services.context import ContextBuilder
from skills import get_skill, SKILL_REGISTRY


HandlerFn = Callable[[dict], Awaitable[dict]]
_NATIVE_SKILLS = frozenset(SKILL_REGISTRY.keys())


class StepDispatcher:

    def __init__(
        self,
        llm: BaseLLM,
        context_builder: ContextBuilder,
        system_prompt: str,
    ) -> None:
        self._llm             = llm
        self._context_builder = context_builder
        self._system          = system_prompt
        self._registry: dict[tuple[str, str], HandlerFn] = {}
        self._skill_cache: dict[str, object] = {}

    def register(self, subagent: str, skill: str, handler: HandlerFn) -> None:
        """
        Registra un handler concreto para un (subagent, skill).
        Tiene prioridad sobre skills nativos y fallback LLM.
        """
        self._registry[(subagent, skill)] = handler

    def registered_handlers(self) -> list[str]:
        """Retorna lista legible de handlers registrados — útil para debug."""
        return [f"{sa}.{sk}" for sa, sk in self._registry.keys()]

    async def dispatch(self, step: PlanStep) -> dict:
        """
        Orden de resolución:
          1. Handler registrado (subagente real)
          2. Skill nativo del agente principal
          3. Fallback LLM
        """
        key = (step.subagent, step.skill)

        if key in self._registry:
            output = await self._registry[key](step.params)
        elif step.skill in _NATIVE_SKILLS:
            output = await self._dispatch_native_skill(step)
        else:
            output = await self._llm_fallback(step)

        return _normalize_output(output)

    async def _dispatch_native_skill(self, step: PlanStep) -> dict:
        skill_name = step.skill
        if skill_name not in self._skill_cache:
            self._skill_cache[skill_name] = get_skill(skill_name, llm=self._llm)
        skill_instance = self._skill_cache[skill_name]
        enriched_params = self._enrich_params(step)
        return await skill_instance.run(enriched_params)  # type: ignore[attr-defined]

    def _enrich_params(self, step: PlanStep) -> dict:
        params  = dict(step.params)
        context = self._context_builder.build_for_step(step)
        params.setdefault("context", context)

        if step.skill == "vuln_analysis":
            recon_out = self._context_builder.get_skill_output("recon")
            if recon_out:
                params.setdefault("open_ports", recon_out.get("open_ports", []))

        elif step.skill == "exploit_research":
            vuln_findings = self._context_builder.get_skill_findings("vuln_analysis")
            if vuln_findings:
                params.setdefault("findings", vuln_findings)
                cves = [
                    f["cve"] for f in vuln_findings
                    if f.get("cve") and f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")
                ]
                params.setdefault("cves", cves)

        elif step.skill == "remediation":
            params.setdefault("findings",     self._context_builder.get_all_findings())
            params.setdefault("recon_output", self._context_builder.get_skill_output("recon") or {})

        elif step.skill == "web_attack":
            # Enriquecer web_attack con payloads generados previamente
            pg_output = self._context_builder.get_skill_output("payload_gen")
            if pg_output:
                params.setdefault("payloads", pg_output.get("payloads", []))
            # Pasar open_ports para construir la base_url correcta
            recon_out = self._context_builder.get_skill_output("recon")
            if recon_out:
                params.setdefault("open_ports", recon_out.get("open_ports", []))

        elif step.skill == "brute_force":
            # Pasar servicios detectados en recon
            recon_out = self._context_builder.get_skill_output("recon")
            if recon_out:
                open_ports = recon_out.get("open_ports", [])
                params.setdefault("open_ports", open_ports)

        elif step.skill == "dns_enum":
            # Para IPs: pasar el target directo
            # Para dominios: el skill lo maneja nativamente
            pass  # params ya tiene target desde el plan

        elif step.skill == "subdomain_finder":
            # Enriquecer con registros A de dns_enum si ya corrio
            dns_out = self._context_builder.get_skill_output("dns_enum")
            if dns_out:
                params.setdefault("a_records", dns_out.get("a_records", []))

        elif step.skill == "metadata_extractor":
            # Enriquecer con subdominios activos y registros A
            sub_out = self._context_builder.get_skill_output("subdomain_finder")
            dns_out = self._context_builder.get_skill_output("dns_enum")
            if sub_out:
                params.setdefault("active_subdomains", sub_out.get("active_subdomains", []))
            if dns_out:
                params.setdefault("a_records", dns_out.get("a_records", []))

        elif step.skill == "port_scan":
            # Si hay lab activo, usar la IP del target del sandbox
            sb_out = self._context_builder.get_skill_output("sandbox_setup")
            if sb_out and sb_out.get("target_ip"):
                params.setdefault("target", sb_out.get("target_ip", params.get("target", "")))

        elif step.skill == "vuln_scan":
            # Enriquecer con open_ports del port_scan real o del recon nativo
            ps_out     = self._context_builder.get_skill_output("port_scan")
            recon_out  = self._context_builder.get_skill_output("recon")
            open_ports = (
                ps_out.get("open_ports", [])    if ps_out    else
                recon_out.get("open_ports", []) if recon_out else []
            )
            params.setdefault("open_ports", open_ports)

        elif step.skill == "exploit":
            # open_ports de port_scan o recon
            ps_out    = self._context_builder.get_skill_output("port_scan")
            recon_out = self._context_builder.get_skill_output("recon")
            open_ports = (
                ps_out.get("open_ports", [])    if ps_out    else
                recon_out.get("open_ports", []) if recon_out else []
            )
            params.setdefault("open_ports", open_ports)
            # Hallazgos HIGH/CRITICAL acumulados para seleccionar vectores
            all_findings = self._context_builder.get_all_findings()
            params.setdefault("findings", [
                f for f in all_findings
                if f.get("severity", "").upper() in ("CRITICAL", "HIGH")
            ])
            # Credenciales de brute_force si existen
            bf_out = self._context_builder.get_skill_output("brute_force")
            if bf_out:
                params.setdefault("credentials", bf_out.get("credentials_found", []))

        elif step.skill == "sandbox_setup":
            # Inyectar session_id desde memoria si no viene en params
            if not params.get("session_id"):
                params["session_id"] = self._context_builder._memory.session_id

        elif step.skill == "network_isolation":
            # Inyectar network_name y attacker_id del output de sandbox_setup
            sb_out = self._context_builder.get_skill_output("sandbox_setup")
            if sb_out:
                params.setdefault("network_name", sb_out.get("network_name", ""))
                params.setdefault("attacker_id",  sb_out.get("attacker_id",  ""))
            if not params.get("session_id"):
                params["session_id"] = self._context_builder._memory.session_id

        elif step.skill == "lab_manager":
            # Inyectar session_id y estado del sandbox para gestión del lab
            if not params.get("session_id"):
                params["session_id"] = self._context_builder._memory.session_id
            sb_out = self._context_builder.get_skill_output("sandbox_setup")
            if sb_out:
                params.setdefault("network_name", sb_out.get("network_name", ""))

        elif step.skill == "code_scan":
            # scan_path ya viene inyectado desde core.py en los params del step
            all_findings = self._context_builder.get_all_findings()
            if all_findings:
                params.setdefault("context",
                    f"Hallazgos previos de red: {len(all_findings)} — "
                    + ", ".join(f.get("title","") for f in all_findings[:5])
                )

        elif step.skill in ("config_hardener", "cve_lookup"):
            # Enriquecer con open_ports y os_guess de recon
            recon_out = self._context_builder.get_skill_output("recon")
            if recon_out:
                params.setdefault("open_ports", recon_out.get("open_ports", []))
                params.setdefault("os_guess",   recon_out.get("os_guess", ""))
            # Pasar todos los hallazgos acumulados para contexto
            params.setdefault("findings", self._context_builder.get_all_findings())

        elif step.skill == "traffic_analysis":
            # Enriquecer con attacker_id del sandbox y hallazgos de pentest
            sb_out = self._context_builder.get_skill_output("sandbox_setup")
            if sb_out:
                params.setdefault("container_id",   sb_out.get("attacker_id", ""))
                params.setdefault("container_name", "cyberagent_target")
            params.setdefault("findings", self._context_builder.get_all_findings())

        elif step.skill == "log_parser":
            # Enriquecer con hallazgos de pentest y exploit para correlacion
            params.setdefault("container_name", "cyberagent_target")
            params.setdefault("findings", self._context_builder.get_all_findings())

        elif step.skill == "artifact_extractor":
            # Recibe hallazgos de traffic_analysis y log_parser ademas del pentest
            traffic_findings  = self._context_builder.get_skill_findings("traffic_analysis")
            log_findings      = self._context_builder.get_skill_findings("log_parser")
            session_findings  = self._context_builder.get_all_findings()
            combined = traffic_findings + log_findings + session_findings
            params.setdefault("container_name", "cyberagent_target")
            params.setdefault("findings", combined)

        elif step.skill == "patch_advisor":
            # patch_advisor necesita todo el contexto de la sesión
            recon_out = self._context_builder.get_skill_output("recon")
            params.setdefault("findings",      self._context_builder.get_all_findings())
            params.setdefault("recon_output",  recon_out or {})
            # Hallazgos específicos de config_hardener y cve_lookup si existen
            params.setdefault("config_issues", self._context_builder.get_skill_findings("config_hardener"))
            params.setdefault("cve_findings",  self._context_builder.get_skill_findings("cve_lookup"))

        return params

    async def _llm_fallback(self, step: PlanStep) -> dict:
        context = self._context_builder.build_for_step(step)
        prompt  = _build_skill_prompt(step, context)
        return self._llm.generate_json(
            prompt,
            system=self._system,
            fallback={"findings": [], "output": {}, "metadata": {}},
        )


# ═══════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════

def _normalize_output(raw: dict) -> dict:
    return {
        "findings": raw.get("findings", []),
        "output":   raw.get("output",   {}),
        "metadata": raw.get("metadata", {}),
    }


def _build_skill_prompt(step: PlanStep, context: str) -> str:
    hint = _SKILL_HINTS.get(step.skill, "Analiza el target y reporta hallazgos relevantes.")
    return f"""
Ejecuta el siguiente skill de ciberseguridad y retorna los resultados.

Subagente : {step.subagent}
Skill     : {step.skill}
Parámetros: {step.params}

Instrucciones del skill:
{hint}

Contexto de la sesión:
{context}

Responde ÚNICAMENTE con este JSON:
{{
  "findings": [
    {{
      "title"          : "nombre técnico del hallazgo",
      "severity"       : "CRITICAL | HIGH | MEDIUM | LOW | INFO",
      "description"    : "descripción técnica precisa",
      "evidence"       : "dato concreto que lo confirma",
      "recommendation" : "paso de remediación específico y accionable",
      "cve"            : "CVE-XXXX-XXXXX o null si no aplica"
    }}
  ],
  "output"  : {{}},
  "metadata": {{}}
}}

Si no hay hallazgos retorna findings como lista vacía [].
No inventes hallazgos — solo reporta lo que la lógica del skill confirmaría.
""".strip()


_SKILL_HINTS: dict[str, str] = {
    "port_scan":          "Simula nmap -sV -sC. Reporta puertos abiertos, servicios y versiones. Marca como hallazgo puertos sensibles (21,23,25,445,3306,5432,6379,27017).",
    "vuln_scan":          "Simula nikto + nuclei. Reporta vulnerabilidades conocidas, headers ausentes y configs inseguras.",
    "exploit":            "Simula explotación controlada. Reporta si fue exitosa, nivel de acceso y evidencia.",
    "dns_enum":           "Simula dig + dnsx. Reporta registros A, MX, TXT, NS, CNAME. Detecta zone transfer y SPF/DMARC ausente.",
    "subdomain_finder":   "Simula subfinder + amass. Reporta subdominios encontrados y cuáles resuelven a IPs activas.",
    "metadata_extractor": "Simula theHarvester. Reporta emails, usuarios, software interno y rutas de red.",
    "web_attack":         "Analiza headers de seguridad, cookies y vectores de inyección web (XSS, SQLi, CSRF, IDOR).",
    "brute_force":        "Verifica credenciales débiles o por defecto en servicios de autenticación expuestos.",
    "payload_gen":        "Genera payloads para las vulnerabilidades encontradas. Reporta tipo de payload y vector de ataque.",
    "sandbox_setup":      "Crea entorno Docker aislado con red privada interna. Reporta estado del entorno.",
    "network_isolation":  "Configura red aislada en Docker. Reporta subredes y reglas de firewall.",
    "lab_manager":        "Gestiona laboratorio de pruebas. Reporta contenedores activos e IPs asignadas.",
    "traffic_analysis":   "Simula Wireshark/tcpdump. Reporta protocolos, conexiones sospechosas y datos en claro.",
    "log_parser":         "Analiza logs del sistema. Reporta intentos de acceso fallidos y patrones anómalos.",
    "artifact_extractor": "Extrae artefactos forenses. Reporta archivos modificados, procesos sospechosos y crontabs.",
    "patch_advisor":      "Genera recomendaciones de parches ordenadas por impacto sobre hallazgos críticos.",
    "config_hardener":    "Analiza configuración de seguridad. Reporta configs inseguras y valores recomendados.",
    "cve_lookup":         "Busca CVEs para versiones de software encontradas. Reporta CVE ID, CVSS y exploit público.",
}
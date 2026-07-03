# SKILL: recon

## Descripción
Reconocimiento pasivo y activo del target.
Recopila información pública y de red sin explotar vulnerabilidades.
Es siempre el PRIMER skill que se activa — todo lo demás depende de su output.

## Cuándo activar
- Al inicio de cualquier sesión con un target nuevo.
- Modos que lo activan: `recon`, `full`.
- Nunca se activa en modo `report`.

## Fases que ejecuta (en orden)
1. **DNS** — registros A, MX, TXT, NS, CNAME. Detecta zone transfer y SPF/DMARC ausente.
2. **Subdominios** — enumeración con subfinder/amass. Filtra los que resuelven activamente.
3. **Puertos** — escaneo nmap -sV -sC sobre el target principal.
4. **Banners** — captura de versiones exactas de software en puertos abiertos.
5. **Metadatos** — búsqueda de emails, usuarios y rutas internas vía OSINT pasivo.

## Herramientas que usa
- `nmap` (port scan + service detection)
- `dig` / `nslookup` (DNS)
- `subfinder`, `amass` (subdominios)
- `theHarvester` (OSINT)

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "nombre técnico del hallazgo",
      "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
      "description": "descripción técnica precisa",
      "evidence": "dato concreto: puerto, versión, banner, registro DNS, etc.",
      "recommendation": "acción de remediación específica",
      "cve": "CVE-XXXX-XXXXX o null"
    }
  ],
  "output": {
    "open_ports": [{"port": 22, "service": "ssh", "version": "OpenSSH 8.2"}],
    "subdomains": ["api.example.com", "admin.example.com"],
    "dns_records": {"A": ["1.2.3.4"], "MX": ["mail.example.com"]},
    "emails_found": ["admin@example.com"],
    "os_guess": "Linux 5.x"
  },
  "metadata": {
    "scan_duration_seconds": 0,
    "tool_used": "nmap + dig",
    "target": ""
  }
}
```

## Reglas del skill
- Reporta SOLO lo confirmado con evidencia directa. Nunca especules.
- Los puertos sensibles (21, 23, 445, 3306, 6379, 27017…) siempre son hallazgo mínimo INFO.
- Un subdominio activo siempre es INFO — puede ser HIGH si expone panel admin.
- No ejecutes nada intrusivo (no exploits, no fuzzing) — eso es vuln_analysis.
- Si nmap no está disponible, indica el error en metadata y retorna findings vacío.
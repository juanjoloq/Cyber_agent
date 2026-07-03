# SKILL: vuln_analysis

## Descripción
Análisis profundo de vulnerabilidades sobre los servicios y puertos
descubiertos por `recon`. Correlaciona versiones de software con CVEs conocidos
y clasifica cada hallazgo por severidad CVSS v3.

## Cuándo activar
- Siempre DESPUÉS de `recon` — depende de su output (puertos + versiones).
- Modos que lo activan: `full`.
- No se activa si recon no encontró puertos abiertos.

## Qué analiza
1. **Versiones de software** → búsqueda en NVD/CVE por producto + versión.
2. **Configuraciones inseguras** → headers HTTP, TLS débil, auth por defecto.
3. **Servicios expuestos** → cada servicio en puerto sensible es analizado.
4. **Cadenas de ataque** → combina hallazgos para identificar rutas de explotación.
5. **Falsos positivos** → descarta hallazgos sin evidencia concreta.

## Herramientas que usa
- `nikto` (web vulnerabilities)
- `nuclei` (templates de vulnerabilidades conocidas)
- `sslscan` / `testssl.sh` (análisis TLS)
- Correlación manual con NVD via CVE IDs

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "nombre técnico del hallazgo",
      "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
      "description": "descripción técnica con contexto de explotabilidad",
      "evidence": "versión exacta, banner, header, respuesta HTTP, etc.",
      "recommendation": "parche específico, versión a la que actualizar, config a cambiar",
      "cve": "CVE-XXXX-XXXXX o null",
      "cvss_score": 0.0,
      "exploitable_remotely": true
    }
  ],
  "output": {
    "vulnerabilities_by_severity": {
      "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0
    },
    "attack_chains": [
      {
        "name": "nombre de la cadena",
        "steps": ["paso 1", "paso 2"],
        "impact": "descripción del impacto final"
      }
    ],
    "services_analyzed": []
  },
  "metadata": {
    "target": "",
    "tool_used": "",
    "scan_duration_seconds": 0
  }
}
```

## Reglas del skill
- Cada CVE mencionado DEBE tener evidencia que lo justifique (versión detectada).
- No reportes CVEs sin confirmar la versión del software afectado.
- `exploitable_remotely: true` solo si el vector de ataque es Network (AV:N en CVSS).
- Un hallazgo sin CVE puede ser MEDIUM si la configuración es claramente insegura.
- Identifica cadenas de ataque: si hay RCE + credenciales por defecto = cadena CRÍTICA.
- Distingue claramente entre "confirmado" y "probable" en la descripción.
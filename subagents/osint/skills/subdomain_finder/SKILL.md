# SKILL: subdomain_finder

## Descripcion
Enumeracion de subdominios activos del target usando multiples tecnicas pasivas.
Identifica superficie de ataque adicional y subdominios con servicios expuestos.

## Cuando activar
- Cuando el target es un dominio con posibles subdominios.
- Despues de dns_enum para ampliar la superficie identificada.
- En modos full y recon.

## Tecnicas de descubrimiento
- Certificados SSL/TLS (crt.sh) -- subdominios en SANs de certificados publicos
- DNS bruteforce pasivo con wordlist comun
- Registros DNS existentes (wildcard detection)
- subfinder si esta disponible

## Subdominios de alto riesgo a detectar
| Subdominio | Riesgo | Razon |
|-----------|--------|-------|
| admin.* | HIGH | Panel de administracion |
| vpn.* | MEDIUM | Acceso remoto corporativo |
| dev.* staging.* | MEDIUM | Entornos sin hardening |
| api.* | MEDIUM | Endpoints de API expuestos |
| ftp.* | HIGH | Servicio FTP |
| mail.* webmail.* | LOW | Servidor de email |
| jenkins.* ci.* | HIGH | CI/CD expuesto |
| grafana.* kibana.* | HIGH | Paneles de monitoring |
| jira.* confluence.* | MEDIUM | Herramientas internas |

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Subdominio de administracion expuesto: admin.example.com",
      "severity": "HIGH",
      "description": "Panel de administracion accesible publicamente.",
      "evidence": "admin.example.com resuelve a 1.2.3.4 -- HTTP 200 en puerto 80",
      "recommendation": "Restringir acceso a admin.example.com por IP o VPN.",
      "cve": null
    }
  ],
  "output": {
    "domain":             "",
    "subdomains_found":   [],
    "active_subdomains":  [],
    "high_risk_subdomains":[],
    "total_found":        0
  },
  "metadata": {
    "target":              "",
    "technique":           "crt.sh | subfinder | dns_bruteforce",
    "subdomains_checked":  0
  }
}
```

## Reglas del skill
- Verificar resolucion activa antes de reportar un subdominio como activo.
- admin.*, jenkins.*, grafana.*, kibana.* son siempre HIGH.
- dev.*, staging.*, test.* son MEDIUM -- entornos sin hardening tipicamente.
- Wildcard DNS (* .dominio.com) es INFO pero puede ocultar subdominios reales.
- No hacer brute force activo al target -- solo fuentes pasivas.
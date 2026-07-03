# SKILL: web_attack

## Descripción
Análisis y explotación controlada de vulnerabilidades en aplicaciones web.
Combina análisis de headers/responses pasivo con pruebas activas usando
los payloads generados por payload_gen.

## Cuándo activar
- Cuando port_scan detectó servicios HTTP/HTTPS activos.
- Siempre después de payload_gen — necesita los payloads generados.
- Modos: full, exploit.

## Fases de análisis

### Fase 1 — Reconocimiento pasivo (sin payloads)
1. Headers de seguridad: Content-Security-Policy, X-Frame-Options, HSTS,
   X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
2. Cookies: flags Secure, HttpOnly, SameSite.
3. Información de versión en headers: Server, X-Powered-By, X-AspNet-Version.
4. Métodos HTTP permitidos (OPTIONS request).
5. Redirecciones y CORS mal configurado.

### Fase 2 — Análisis activo (con payloads)
1. XSS en parámetros GET/POST visibles.
2. SQLi en parámetros de búsqueda/login.
3. Path traversal en parámetros de archivo.
4. IDOR en IDs numéricos/GUIDs.
5. CSRF en formularios sin token.
6. Open redirect en parámetros de URL.

## Herramientas que usa
- `curl` (requests manuales y header analysis)
- `ffuf` (fuzzing de endpoints y parámetros)
- `sqlmap` (SQLi automatizado — solo con hallazgo previo confirmado)
- Payloads de payload_gen

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "nombre de la vulnerabilidad web",
      "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
      "description": "descripción técnica con contexto de explotabilidad",
      "evidence": "request/response exacto que confirma la vuln",
      "recommendation": "corrección específica con ejemplo de código seguro",
      "cve": "CVE o CWE"
    }
  ],
  "output": {
    "headers_analyzed": {},
    "cookies_analyzed": [],
    "endpoints_found":  [],
    "vulnerabilities_confirmed": [],
    "requests_made": 0
  },
  "metadata": {
    "target": "",
    "base_url": "",
    "tool_used": "",
    "scan_duration_seconds": 0
  }
}
```

## Reglas del skill
- La fase 1 (headers) es siempre obligatoria antes de lanzar payloads.
- No lanzar sqlmap sin un hallazgo previo de SQLi en la fase activa.
- Rate limit: máximo 20 req/s para no derribar la aplicación.
- Confirmar TODA vulnerabilidad con evidencia request/response real.
- Un header ausente es INFO, no HIGH — el contexto determina la severidad.
- CORS permisivo es MEDIUM si no hay credenciales en el request, HIGH si las hay.
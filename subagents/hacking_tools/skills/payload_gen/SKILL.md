# SKILL: payload_gen

## Descripción
Genera payloads adaptados al contexto específico del target.
Crea variantes con encoding y bypass de WAF cuando sea necesario.
NO ejecuta los payloads — los genera listos para que web_attack los use.

## Cuándo activar
- Después de vuln_analysis cuando se confirman vectores de inyección.
- Cuando web_attack necesita payloads específicos para un contexto.
- Antes de exploit para preparar los vectores de ataque.

## Tipos de payload que genera

### Inyección web
- **XSS**: reflected, stored, DOM-based. Con y sin filtros. Bypass de WAF.
- **SQLi**: UNION-based, blind boolean, time-based, error-based. MySQL/PostgreSQL/MSSQL.
- **Command injection**: Linux y Windows. Con espacios, sin espacios, IFS bypass.
- **SSTI**: Jinja2, Twig, FreeMarker. Read/write/RCE progressivo.
- **Path traversal**: `../`, URL encoded, double encoded, null byte.
- **XXE**: básico, blind OOB, con filtros de entidad.
- **SSRF**: redirección, protocolo file://, gopher://, dict://.

### Autenticación
- **JWT**: alg:none, weak secret brute, kid injection.
- **OAuth**: redirect_uri bypass, state fixation.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Payload generado — XSS reflected en parámetro search",
      "severity": "HIGH",
      "description": "Payload XSS adaptado al contexto del target con bypass de filtro básico.",
      "evidence": "Parámetro vulnerable: ?search= | Filtro detectado: < > bloqueados",
      "recommendation": "Sanitizar input con htmlspecialchars(). Implementar CSP.",
      "cve": "CWE-79"
    }
  ],
  "output": {
    "payloads": [
      {
        "type": "XSS | SQLi | CMDi | SSTI | PathTraversal | XXE | SSRF | JWT",
        "context": "descripción del contexto donde aplica",
        "payload": "el payload exacto listo para usar",
        "payload_encoded": "versión URL-encoded si aplica",
        "waf_bypass": "variante para evadir WAF o null si no aplica",
        "injection_point": "parámetro o header donde se inyecta",
        "success_indicator": "cómo confirmar que funcionó",
        "notes": "condiciones especiales o precauciones"
      }
    ],
    "target_context": "resumen del contexto analizado",
    "recommended_order": ["tipo1", "tipo2"]
  },
  "metadata": {
    "target": "",
    "vulnerabilities_targeted": [],
    "total_payloads": 0
  }
}
```

## Reglas del skill
- Generar payloads en orden de menor a mayor impacto (PoC primero, RCE último).
- Siempre incluir la versión mínima que confirme la vuln y la versión de impacto real.
- Nunca generar payloads destructivos (rm -rf /, DROP DATABASE) como primera opción.
- Los payloads de SQLi no deben incluir `--` DROP/DELETE/UPDATE sin confirmación.
- Adaptar el payload al sistema operativo y lenguaje detectados en recon.
- Incluir siempre el `success_indicator` — sin él el payload no sirve.
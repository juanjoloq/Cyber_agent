# SKILL: cve_lookup

## Descripción
Correlaciona versiones de software detectadas en recon con CVEs públicos conocidos.
Evalúa explotabilidad, disponibilidad de exploit y prioriza por impacto real.

## Cuándo activar
- Siempre después de port_scan — necesita versiones de software exactas.
- En modos full y report.
- Especialmente valioso cuando se detectan versiones antiguas en banners.

## Proceso de correlación

### Entrada esperada
```
Puerto 22: OpenSSH 8.2p1
Puerto 80: Apache httpd 2.4.41
Puerto 3306: MySQL 5.7.32
Puerto 6379: Redis 6.0.9
```

### Para cada software + versión:
1. Identificar el rango de versiones afectadas por CVEs conocidos.
2. Confirmar que la versión detectada cae en el rango vulnerable.
3. Evaluar CVSS v3 score y vector de ataque.
4. Verificar si existe exploit público (ExploitDB, Metasploit, GitHub PoC).
5. Verificar si está en CISA KEV (explotación activa confirmada en la naturaleza).
6. Determinar la versión que resuelve el problema.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "OpenSSH 8.2p1 — CVE-2023-38408 RCE via ssh-agent",
      "severity": "CRITICAL",
      "description": "Vulnerabilidad en ssh-agent permite RCE cuando se reenvía a un servidor malicioso. Versiones anteriores a 9.3p2 afectadas.",
      "evidence": "Versión detectada: OpenSSH 8.2p1 — en rango vulnerable (< 9.3p2)",
      "recommendation": "Actualizar OpenSSH a 9.3p2 o superior: apt-get install openssh-server",
      "cve": "CVE-2023-38408"
    }
  ],
  "output": {
    "software_analyzed": [
      {
        "name":              "OpenSSH",
        "version_detected":  "8.2p1",
        "port":              22,
        "cves_found":        ["CVE-2023-38408", "CVE-2021-41617"],
        "highest_cvss":      9.8,
        "exploit_available": true,
        "in_cisa_kev":       false,
        "fix_version":       "9.3p2"
      }
    ],
    "total_cves_found":    0,
    "critical_cves":       0,
    "exploit_available":   0,
    "in_cisa_kev":         0
  },
  "metadata": {
    "target":             "",
    "versions_analyzed":  0,
    "lookup_method":      "llm_knowledge_base"
  }
}
```

## Reglas del skill
- NUNCA reportar un CVE sin confirmar que la versión detectada está en el rango afectado.
- Incluir SIEMPRE el rango exacto de versiones vulnerables en la evidencia.
- `exploit_available: true` solo si hay confirmación de exploit público conocido.
- `in_cisa_kev: true` solo para CVEs documentados en el catálogo CISA KEV.
- Priorizar CVEs con exploit disponible Y explotación activa (in_cisa_kev) primero.
- Si no se detectó la versión exacta, reportar como INFO con nota "versión no confirmada".
- Ordenar findings: CRITICAL con exploit → CRITICAL sin exploit → HIGH → MEDIUM.
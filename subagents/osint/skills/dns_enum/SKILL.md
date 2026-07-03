# SKILL: dns_enum

## Descripcion
Enumeracion completa de registros DNS del target.
Detecta configuraciones debiles, zone transfer y registros de seguridad ausentes.

## Cuando activar
- Siempre que el target sea un dominio (no IP pura).
- Primer skill de OSINT.

## Que enumera
- Registros A, AAAA, MX, NS, TXT, CNAME, SOA
- Zone transfer (AXFR)
- SPF, DMARC, DKIM
- Nameservers y proveedor de hosting

## Herramientas
- dig, nslookup, host

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Zone transfer habilitado",
      "severity": "HIGH",
      "description": "El servidor DNS permite AXFR sin restriccion.",
      "evidence": "dig AXFR @ns1.example.com retorno registros completos",
      "recommendation": "Restringir AXFR solo a secundarios autorizados.",
      "cve": null
    }
  ],
  "output": {
    "domain": "", "a_records": [], "mx_records": [],
    "ns_records": [], "txt_records": [], "spf": "",
    "dmarc": "", "zone_transfer": false, "nameservers": []
  },
  "metadata": {
    "target": "", "dig_available": false, "resolver_used": "system"
  }
}
```

## Reglas del skill
- SPF ausente es LOW. DMARC ausente es LOW.
- Zone transfer exitoso es HIGH siempre.
- Si el target es IP: intentar reverse DNS y reportar INFO.
- Registros TXT pueden tener tokens -- revisar siempre.
# SKILL: metadata_extractor

## Descripcion
Extrae metadatos de documentos publicos y fuentes OSINT para identificar
emails, usuarios, tecnologias internas y rutas de sistema expuestas.

## Cuando activar
- Cuando el target tiene un dominio con presencia web publica.
- Complementa dns_enum y subdomain_finder con informacion humana.
- En modos full y recon.

## Que extrae

### Documentos publicos (PDF, DOCX, XLSX)
- Autor del documento (puede revelar nombre de usuario del dominio)
- Software usado (versiones internas, posibles CVEs)
- Rutas de sistema (C:\Users\admin\Documents\..., /home/user/...)
- Fechas de modificacion (revelan actividad y zona horaria)

### Emails y usuarios
- Emails corporativos en paginas web, PDFs, LinkedIn
- Nombres de usuarios que pueden ser cuentas del sistema
- Patrones de email (nombre.apellido@empresa.com)

### Tecnologias expuestas
- Headers HTTP: Server, X-Powered-By, X-Generator
- Meta tags HTML: generator, author
- Comentarios HTML con informacion de desarrollo
- Archivos robots.txt y sitemap.xml

### Herramientas
- theHarvester para emails y subdominios
- exiftool para metadatos de documentos
- curl para headers y meta tags

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Emails corporativos expuestos publicamente",
      "severity": "MEDIUM",
      "description": "3 emails corporativos encontrados en fuentes publicas.",
      "evidence": "admin@empresa.com, dev@empresa.com encontrados en LinkedIn/web",
      "recommendation": "Educar empleados sobre exposicion de emails. Implementar SPF/DMARC.",
      "cve": null
    }
  ],
  "output": {
    "emails_found":       [],
    "usernames_found":    [],
    "technologies":       [],
    "internal_paths":     [],
    "documents_analyzed": 0,
    "sources_checked":    []
  },
  "metadata": {
    "target":                 "",
    "theharvester_available": false,
    "exiftool_available":     false
  }
}
```

## Reglas del skill
- Rutas internas en metadatos son MEDIUM -- revelan estructura del sistema.
- Credenciales en metadatos son CRITICAL siempre.
- Emails expuestos son MEDIUM -- facilitan phishing y brute force.
- No acceder a documentos que requieran autenticacion.
- theHarvester: usar solo fuentes pasivas (google, bing, certspotter).
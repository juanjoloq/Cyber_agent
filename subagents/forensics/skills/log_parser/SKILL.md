# SKILL: log_parser

## Descripción
Analiza logs del sistema y aplicaciones buscando indicadores de compromiso,
intentos de acceso no autorizado y actividad anómala post-explotación.

## Cuándo activar
- Después de exploit — correlaciona acceso con evidencia en logs.
- Siempre en modo full — los logs cuentan la historia del ataque.
- Cuando hay sospecha de actividad maliciosa en el sistema.

## Fuentes de logs analizadas

### Sistema Linux
- /var/log/auth.log — SSH, sudo, su, logins fallidos
- /var/log/syslog — eventos del sistema
- /var/log/kern.log — errores del kernel

### Servicios web
- /var/log/apache2/access.log — requests HTTP, IPs, user agents
- /var/log/apache2/error.log — errores PHP, path traversal, SQLi

### Bases de datos
- /var/log/mysql/error.log — conexiones fallidas
- Redis logs — conexiones y comandos

### Contenedor Docker
- docker logs container — stdout/stderr del proceso principal

## Patrones IoC que detecta

| Patron | Severidad | Descripcion |
|--------|-----------|-------------|
| Failed password for root x N | HIGH | Brute force SSH |
| Accepted password for root | CRITICAL | Login root exitoso |
| sudo: COMMAND= | HIGH | Escalada de privilegios |
| UNION SELECT en access.log | HIGH | SQL injection |
| ../ en access.log | HIGH | Path traversal |
| wget o curl http en auth.log | CRITICAL | Descarga post-explotacion |
| useradd o usermod | CRITICAL | Usuario nuevo creado |
| crontab modificado | HIGH | Persistencia instalada |

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Brute force SSH detectado — 47 intentos fallidos",
      "severity": "HIGH",
      "description": "47 intentos SSH fallidos en 3 minutos desde 172.20.0.2.",
      "evidence": "auth.log: May 8 15:40:01 sshd[1234]: Failed password for root from 172.20.0.2",
      "recommendation": "Implementar fail2ban. Deshabilitar PasswordAuthentication.",
      "cve": null
    }
  ],
  "output": {
    "logs_analyzed":      [],
    "failed_logins":      0,
    "successful_logins":  0,
    "suspicious_commands":[],
    "ioc_found":          [],
    "timeline":           []
  },
  "metadata": {
    "target":         "",
    "log_source":     "container | file | simulated",
    "lines_analyzed": 0
  }
}
```

## Reglas del skill
- Contar intentos fallidos agrupados por IP y usuario.
- Un login exitoso de root desde IP externa es siempre CRITICAL.
- Incluir fragmento exacto del log como evidencia.
- Si no hay acceso a logs reales, analizar con LLM usando el contexto de sesion.
- timeline: ordenar eventos cronologicamente cuando haya timestamps.

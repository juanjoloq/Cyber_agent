# SKILL: config_hardener

## Descripción
Analiza configuraciones actuales del sistema y servicios, detecta desviaciones
de las mejores prácticas de seguridad y genera las configuraciones corregidas.

Trabaja con los servicios y versiones detectados en la fase de recon.
No ejecuta cambios — genera las configuraciones y comandos listos para aplicar.

## Cuándo activar
- Después de port_scan y vuln_scan — necesita saber qué servicios están corriendo.
- Siempre en modo full y report.
- Especialmente útil cuando se detectan versiones antiguas o configuraciones expuestas.

## Qué analiza por categoría

### Servicios de red
- **SSH**: PermitRootLogin, PasswordAuthentication, Protocol, algoritmos de cifrado,
  MaxAuthTries, LoginGraceTime, AllowUsers/AllowGroups.
- **HTTP/HTTPS**: Headers de seguridad, TLS version, cipher suites, HSTS,
  directory listing, server tokens, métodos HTTP permitidos.
- **MySQL/PostgreSQL**: usuarios anónimos, acceso remoto root, contraseñas vacías,
  bases de datos de prueba, permisos excesivos.
- **Redis**: requirepass, bind address, protected-mode, comandos renombrados.
- **FTP**: acceso anónimo, modo pasivo, TLS.

### Sistema operativo
- Actualizaciones de seguridad pendientes.
- Servicios innecesarios activos.
- Permisos de archivos críticos (/etc/passwd, /etc/shadow, /etc/sudoers).
- Usuarios con shell activa que no deberían tenerla.
- SUID/SGID bits en binarios no estándar.

### Contenedores Docker
- Contenedores corriendo como root.
- Capabilities excesivas.
- Volúmenes con /etc o /var/run/docker.sock montados.
- Imágenes con etiqueta :latest en producción.
- Red host o privileged mode.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "SSH permite login como root",
      "severity": "HIGH",
      "description": "PermitRootLogin yes permite acceso directo al sistema como superusuario.",
      "evidence": "sshd_config: PermitRootLogin yes — detectado en puerto 22",
      "recommendation": "Establecer PermitRootLogin no en /etc/ssh/sshd_config",
      "cve": null
    }
  ],
  "output": {
    "configs_analyzed": [],
    "hardened_configs": [
      {
        "service": "ssh",
        "file": "/etc/ssh/sshd_config",
        "changes": [
          {
            "setting":      "nombre del parámetro",
            "current":      "valor actual",
            "recommended":  "valor recomendado",
            "command":      "comando exacto para aplicar",
            "verification": "comando para verificar"
          }
        ]
      }
    ],
    "estimated_effort_minutes": 0
  },
  "metadata": {
    "target": "",
    "services_analyzed": [],
    "os_detected": "",
    "framework": "CIS Benchmarks"
  }
}
```

## Reglas del skill
- Adaptar los comandos al OS detectado (apt vs yum vs apk vs sc.exe).
- El campo `verification` es OBLIGATORIO — sin él el equipo no puede confirmar el cambio.
- Para cada cambio mostrar el valor actual Y el recomendado — no solo "cambiar esto".
- Quick wins primero: cambios en archivos de config que no requieren reinicio.
- No sugerir deshabilitar servicios sin confirmar que no son críticos para el sistema.
- Para SSH: nunca deshabilitar completamente si es el único acceso remoto.
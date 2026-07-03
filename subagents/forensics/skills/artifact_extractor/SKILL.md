# SKILL: artifact_extractor

## Descripcion
Extrae artefactos forenses del sistema target: archivos modificados recientemente,
procesos sospechosos, conexiones activas, usuarios, crontabs y mecanismos de persistencia.

## Cuando activar
- Despues de exploit para verificar que dejo el atacante en el sistema.
- Cuando hay sospecha de persistencia instalada.
- Para completar el analisis forense post-intrusion.

## Categorias de artefactos

### Persistencia
- Crontabs: crontab -l, /var/spool/cron/, /etc/cron.d/
- Servicios systemd nuevos: /etc/systemd/system/
- Scripts de inicio: /etc/rc.local, /etc/init.d/
- SSH authorized_keys: /root/.ssh/, /home/*/.ssh/

### Usuarios y accesos
- Usuarios creados recientemente por UID en /etc/passwd
- Usuarios con shell activa no esperada
- Grupos con privilegios elevados

### Archivos sospechosos
- Archivos modificados en las ultimas 24h: find / -newer /etc/passwd
- Binarios SUID no estandar: find / -perm -4000
- Archivos en /tmp, /dev/shm: posibles droppers o shells

### Procesos y red
- Procesos corriendo como root inesperados
- Conexiones de red activas: netstat -tlnp
- Puertos en LISTEN no documentados

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Archivo sospechoso en /tmp",
      "severity": "CRITICAL",
      "description": "Binario ejecutable en /tmp creado hace 2 horas.",
      "evidence": "/tmp/.hidden_shell permisos 755, owner root, modified 15:42",
      "recommendation": "Eliminar el archivo y revisar crontabs y authorized_keys.",
      "cve": null
    }
  ],
  "output": {
    "persistence_mechanisms": [],
    "suspicious_files":       [],
    "suspicious_processes":   [],
    "open_connections":       [],
    "users_found":            [],
    "artifacts_extracted":    0
  },
  "metadata": {
    "target":       "",
    "source":       "container | simulated",
    "commands_run": []
  }
}
```

## Reglas del skill
- Reportar SOLO artefactos realmente sospechosos, no listar todo.
- authorized_keys modificadas en root son siempre CRITICAL.
- Procesos en /tmp o /dev/shm son siempre sospechosos.
- Binarios SUID: comparar con lista de estandares esperados.
- Si no hay acceso al sistema, analizar basandose en hallazgos de exploit.

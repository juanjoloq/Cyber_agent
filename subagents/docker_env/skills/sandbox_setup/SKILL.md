# SKILL: sandbox_setup

## Descripción
Crea y verifica el entorno sandbox completo para la sesión de análisis.
Levanta la red interna aislada, el contenedor attacker y opcionalmente
el contenedor target vulnerable.

Es siempre el PRIMER skill del subagente — todo lo demás depende de él.

## Cuándo activar
- Al inicio de cualquier sesión en modo full o exploit.
- Antes de cualquier herramienta ofensiva activa.
- Cuando el operador necesita un entorno limpio para análisis.

## Qué crea

### Red interna
- Driver: bridge con flag --internal (sin salida a internet)
- Subnet: 172.20.<session_octet>.0/24 (único por sesión)
- Nombre: cyberagent_<session_id>

### Contenedor attacker
- Imagen: cyberagent/kali-tools:latest
- Nombre: cyberagent_<session_id>_attacker
- IP fija: 172.20.<session_octet>.2
- Capabilities: NET_ADMIN, NET_RAW
- Volúmenes: evidence/, reports/, loot/ montados en /workspace/

### Contenedor target (opcional)
- Imagen: cyberagent/target-lab:latest
- Nombre: cyberagent_<session_id>_target
- IP fija: 172.20.<session_octet>.3
- Servicios: SSH, FTP, Apache+DVWA, MySQL, Redis

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Sandbox creado exitosamente",
      "severity": "INFO",
      "description": "Entorno Docker aislado listo para análisis.",
      "evidence": "Red: cyberagent_abc123 | Attacker: 172.20.1.2 | Target: 172.20.1.3",
      "recommendation": "Usar 172.20.1.3 como target en los siguientes pasos del pipeline.",
      "cve": null
    }
  ],
  "output": {
    "network_name":     "cyberagent_abc123",
    "network_subnet":   "172.20.1.0/24",
    "attacker_ip":      "172.20.1.2",
    "attacker_id":      "container_id",
    "target_ip":        "172.20.1.3",
    "target_id":        "container_id",
    "target_services":  [{"port": 22, "service": "ssh"}, {"port": 80, "service": "http"}],
    "docker_available": true,
    "sandbox_active":   true,
    "cleanup_command":  "docker network rm cyberagent_abc123 && docker rm -f attacker target"
  },
  "metadata": {
    "session_id":       "",
    "created_at":       "",
    "docker_version":   ""
  }
}
```

## Reglas del skill
- Si Docker no está disponible, reportar INFO y continuar — el pipeline no debe bloquearse.
- La red SIEMPRE debe ser --internal. Si no se puede crear con --internal, no crear.
- Registrar SIEMPRE el cleanup_command para que el operador pueda limpiar manualmente.
- Si el contenedor target ya existe con el mismo nombre, reutilizarlo (idempotente).
- Healthcheck obligatorio antes de declarar el sandbox como listo.
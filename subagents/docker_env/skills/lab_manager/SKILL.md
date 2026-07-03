# SKILL: lab_manager

## Descripción
Gestiona el ciclo de vida completo del laboratorio — estado de contenedores,
ejecución de comandos dentro del attacker, y cleanup garantizado al finalizar.

Es el skill operativo del subagente: mientras sandbox_setup crea y
network_isolation verifica, lab_manager opera el laboratorio en ejecución.

## Cuándo activar
- Cuando se necesita ejecutar un comando dentro del contenedor attacker.
- Para verificar el estado actual de todos los contenedores de la sesión.
- Al finalizar la sesión para garantizar el cleanup completo.
- Cuando un contenedor falla y necesita reiniciarse.

## Operaciones disponibles

### Estado (action: status)
Lista todos los contenedores de la sesión con su estado, IP y uptime.

### Ejecutar comando (action: exec)
Ejecuta un comando dentro del contenedor attacker y retorna el output.
Ej: nmap -sV 172.20.1.3, nikto -h http://172.20.1.3

### Cleanup (action: cleanup)
Destruye todos los contenedores y redes de la sesión. Idempotente.

### Restart (action: restart)
Reinicia un contenedor específico de la sesión.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Lab operativo — 2 contenedores activos",
      "severity": "INFO",
      "description": "Todos los contenedores de la sesión están corriendo.",
      "evidence": "attacker: running (172.20.1.2) | target: running (172.20.1.3)",
      "recommendation": "Al finalizar ejecutar el cleanup_command para liberar recursos.",
      "cve": null
    }
  ],
  "output": {
    "action":     "status | exec | cleanup | restart",
    "containers": [
      {
        "name":    "cyberagent_abc123_attacker",
        "status":  "running | stopped | error",
        "ip":      "172.20.1.2",
        "uptime":  "2 hours",
        "role":    "attacker | target | monitor"
      }
    ],
    "exec_output":    "",
    "exec_exit_code": 0,
    "cleanup_done":   false,
    "resources_freed":[]
  },
  "metadata": {
    "session_id": "",
    "action":     "",
    "timestamp":  ""
  }
}
```

## Reglas del skill
- exec solo permitido en el contenedor attacker — nunca directamente en el target.
- cleanup es irreversible — confirmar antes de ejecutar en sesiones largas.
- Timeout de 120s para comandos exec — cortar si excede para no bloquear el pipeline.
- Registrar SIEMPRE el exit_code del comando — 0 = éxito, cualquier otro = revisar.
- Si un contenedor está stopped inesperadamente → HIGH, incluir los últimos logs.
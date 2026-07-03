# SKILL: network_isolation

## Descripción
Configura y verifica el aislamiento de red entre contenedores.
Asegura que ningún tráfico pueda escapar del sandbox al host o a internet.
Analiza las reglas de red actuales y detecta configuraciones permisivas.

## Cuándo activar
- Después de sandbox_setup — necesita la red ya creada.
- Cuando se van a ejecutar herramientas ofensivas activas.
- Siempre que el operador quiera verificar que el entorno está correctamente aislado.

## Qué verifica y configura

### Verificación de aislamiento
1. Red marcada como --internal (sin gateway a internet).
2. No hay reglas iptables que permitan tráfico entre la red del lab y la del host.
3. El contenedor target no puede hacer requests a internet.
4. El contenedor attacker puede llegar al target pero no a IPs externas.

### Segmentación adicional (opcional)
- Crear subred separada para el monitor de tráfico.
- Agregar reglas iptables específicas si el operador lo requiere.
- Configurar rate limiting para evitar saturar el host con tráfico de lab.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Red lab correctamente aislada",
      "severity": "INFO",
      "description": "La red cyberagent_abc123 está configurada como --internal sin acceso a internet.",
      "evidence": "docker network inspect: Internal=true, no gateway asignado",
      "recommendation": "Verificar periódicamente con: docker network inspect cyberagent_abc123",
      "cve": null
    }
  ],
  "output": {
    "network_name":     "cyberagent_abc123",
    "is_internal":      true,
    "has_gateway":      false,
    "internet_reachable": false,
    "connected_containers": [],
    "isolation_score":  100,
    "rules_applied":    [],
    "verify_command":   "docker network inspect cyberagent_abc123 | grep -i internal"
  },
  "metadata": {
    "session_id": "",
    "network_name": ""
  }
}
```

## Reglas del skill
- `is_internal: false` es siempre HIGH — la red NO está aislada.
- `internet_reachable: true` desde el target es CRITICAL — brecha de aislamiento.
- No modificar reglas iptables del host sin confirmación explícita del operador.
- El isolation_score (0-100) es determinista: 100 = aislado, -20 por cada brecha.
- Reportar el verify_command exacto para que el operador pueda confirmar manualmente.
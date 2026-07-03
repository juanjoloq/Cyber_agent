# SKILL: remediation - Plan de remediación

## Descripción
Genera un plan de remediación completo, ordenado por prioridad y accionable.
Convierte los hallazgos de `vuln_analysis` y `exploit_research` en pasos
concretos que el equipo de operaciones puede ejecutar inmediatamente.

Este skill es el ÚLTIMO del pipeline del agente principal — sintetiza todo.

## Cuándo activar
- Siempre DESPUÉS de `vuln_analysis` (y opcionalmente `exploit_research`).
- Modos que lo activan: `full`, `report`.
- Se activa aunque no haya hallazgos (el reporte debe indicar estado limpio).

## Qué genera
1. **Quick wins** → remediaciones que toman < 1 hora y mitigan riesgo crítico.
2. **Plan a corto plazo** → cambios de configuración y parches (1-7 días).
3. **Plan a largo plazo** → rediseño de arquitectura y procesos (1-4 semanas).
4. **Comandos exactos** → pasos shell/config que el equipo puede copiar y ejecutar.
5. **Verificación** → cómo confirmar que cada remediación fue exitosa.

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Remediación: [nombre del hallazgo original]",
      "severity": "INFO",
      "description": "resumen de qué se remedia y por qué es prioritario",
      "evidence": "hallazgo original que origina esta remediación",
      "recommendation": "pasos detallados de remediación",
      "cve": "CVE asociado o null"
    }
  ],
  "output": {
    "quick_wins": [
      {
        "title": "nombre de la acción",
        "effort": "< 1 hora",
        "impact": "CRITICAL | HIGH | MEDIUM",
        "command": "comando exacto o null si no aplica",
        "verification": "cómo verificar que se aplicó correctamente"
      }
    ],
    "short_term": [],
    "long_term": [],
    "summary": "resumen ejecutivo del estado de seguridad y próximos pasos"
  },
  "metadata": {
    "target": "",
    "total_findings_addressed": 0,
    "estimated_remediation_hours": 0
  }
}
```

## Reglas del skill
- Ordena siempre: CRITICAL → HIGH → MEDIUM → LOW.
- Cada `command` debe ser un comando real, ejecutable, específico al software detectado.
- El campo `verification` es OBLIGATORIO — sin él el equipo no sabe si funcionó.
- `quick_wins` son acciones que no requieren downtime ni cambios de arquitectura.
- Si no hay hallazgos, genera un reporte de estado limpio con recomendaciones preventivas.
- Adapta los comandos al OS/software detectado en recon (no pongas comandos genéricos).
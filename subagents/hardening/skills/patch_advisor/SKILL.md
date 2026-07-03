# SKILL: patch_advisor

## Descripción
Genera el plan de parches y remediaciones priorizado para todos los hallazgos
de la sesión. Es el skill de cierre del subagente hardening — sintetiza todo.

Combina los hallazgos de config_hardener, cve_lookup y cualquier otro hallazgo
de la sesión en un plan de acción ordenado por impacto y facilidad.

## Cuándo activar
- Siempre al final del pipeline — después de config_hardener y cve_lookup.
- En modo report para sesiones previas.
- Es el único skill que puede activarse solo con los hallazgos de memoria.

## Estructura del plan de parches

### Categorías de acción
1. **Inmediato** (< 1 hora, sin downtime): Cambios de configuración en archivos.
2. **Corto plazo** (1-7 días, ventana de mantenimiento): Parches de software, reinicios.
3. **Medio plazo** (1-4 semanas): Rediseño de arquitectura, segmentación de red.
4. **Largo plazo** (> 1 mes): Proyectos de hardening profundo, migración de sistemas.

### Criterio de priorización
```
Prioridad = Severidad × Explotabilidad × Exposición
- CRITICAL + exploit público + expuesto a internet → Acción inmediata
- HIGH + sin exploit → Corto plazo
- MEDIUM → Medio plazo según contexto
- LOW/INFO → Backlog de hardening
```

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Plan de parches — resumen ejecutivo",
      "severity": "INFO",
      "description": "Se identificaron N hallazgos. M requieren acción inmediata.",
      "evidence": "Basado en hallazgos de la sesión actual",
      "recommendation": "Ver plan detallado en output.action_plan",
      "cve": null
    }
  ],
  "output": {
    "action_plan": {
      "immediate": [
        {
          "priority":      1,
          "title":         "nombre de la acción",
          "finding_ref":   "título del hallazgo que origina esta acción",
          "effort":        "< 1 hora",
          "impact":        "CRITICAL | HIGH | MEDIUM",
          "command":       "comando exacto copy-paste ready",
          "verification":  "cómo confirmar que se aplicó",
          "rollback":      "cómo revertir si algo falla",
          "cve_fixed":     ["CVE-XXXX-XXXXX"]
        }
      ],
      "short_term":  [],
      "medium_term": [],
      "long_term":   []
    },
    "metrics": {
      "total_actions":     0,
      "immediate_count":   0,
      "short_term_count":  0,
      "estimated_total_hours": 0,
      "risk_reduction_estimate": "alto | medio | bajo"
    },
    "executive_summary": "texto breve para no técnicos"
  },
  "metadata": {
    "target":              "",
    "total_findings_input":0,
    "plan_generated_at":   ""
  }
}
```

## Reglas del skill
- Ordenar cada categoría por prioridad numérica (1 = más urgente).
- `command` siempre copy-paste ready — adaptado al OS detectado.
- `rollback` obligatorio para cambios en servicios críticos (SSH, firewall).
- `verification` obligatorio — sin él el equipo no puede cerrar el ticket.
- Agrupar hallazgos relacionados en una sola acción cuando sea eficiente.
- El `executive_summary` máximo 5 oraciones — lenguaje para dirección, no técnico.
- Estimar horas realistas: un cambio de config = 15 min, un parche con prueba = 2 hrs.
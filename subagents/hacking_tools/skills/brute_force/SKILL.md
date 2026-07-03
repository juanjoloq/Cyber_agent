# SKILL: brute_force

## Descripción
Ataque de fuerza bruta y credential stuffing contra servicios de autenticación.
Usa Hydra como herramienta principal con wordlists calibradas por servicio.

## Cuándo activar
- Cuando port_scan detectó servicios de autenticación expuestos (SSH, FTP, HTTP login, RDP).
- Cuando se encontraron credenciales por defecto sospechosas en la fase de recon.
- Solo en entorno Docker sandbox o en targets explícitamente autorizados.

## Servicios soportados
| Servicio | Puerto | Herramienta | Wordlist por defecto |
|---|---|---|---|
| SSH | 22 | Hydra | top-usernames + rockyou-100 |
| FTP | 21 | Hydra | anonymous + common-ftp-users |
| HTTP Basic Auth | 80/443 | Hydra | admin/admin, admin/password, etc. |
| HTTP Form | 80/443 | Hydra | top-usernames + common-passwords |
| MySQL | 3306 | Hydra | root + empty/root/mysql |
| Redis | 6379 | Hydra | empty password check |
| SMB | 445 | Hydra | Administrator + common |
| RDP | 3389 | Hydra | Administrator + common |

## Parámetros de seguridad
- Máximo 3 threads por defecto (no derribar el servicio)
- Rate limit: máximo 10 intentos por segundo
- Stop on first success: sí por defecto
- Timeout por intento: 5 segundos

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Credenciales débiles encontradas — SSH root:toor",
      "severity": "CRITICAL",
      "description": "El servicio SSH acepta login con credenciales por defecto.",
      "evidence": "hydra -l root -p toor ssh://172.20.0.3 → [22][ssh] host: 172.20.0.3 login: root password: toor",
      "recommendation": "Cambiar contraseña inmediatamente. Deshabilitar login root. Usar autenticación por clave.",
      "cve": null
    }
  ],
  "output": {
    "service": "ssh",
    "target": "",
    "credentials_found": [
      {"username": "root", "password": "toor", "service": "ssh"}
    ],
    "attempts_made": 0,
    "duration_seconds": 0,
    "command_used": ""
  },
  "metadata": {
    "tool": "hydra",
    "wordlist_used": "",
    "threads": 3,
    "target": ""
  }
}
```

## Reglas del skill
- Máximo 500 intentos por sesión sin confirmación explícita del operador.
- Nunca usar wordlists grandes (rockyou completo) sin `--confirm-large-wordlist`.
- Si se encuentran credenciales, detener inmediatamente (stop_on_first=True).
- Rate limit obligatorio: nunca más de 10 req/s.
- Registrar SIEMPRE el comando exacto ejecutado para trazabilidad.
- No intentar brute force sobre servicios sin autenticación confirmada.
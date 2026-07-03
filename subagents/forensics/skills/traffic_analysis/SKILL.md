# SKILL: traffic_analysis

## Descripción
Análisis de tráfico de red para detectar actividad maliciosa, exfiltración
de datos, reverse shells y comunicaciones en texto claro con datos sensibles.

## Cuándo activar
- Después de hacking_tools — busca evidencia del ataque en el tráfico.
- Cuando hay sospecha de exfiltración de datos.
- Para correlacionar con hallazgos de pentest confirmados.

## Qué detecta

### Protocolos inseguros
- HTTP con credenciales en texto claro (Basic Auth, formularios POST)
- FTP con usuario/contraseña visibles
- Telnet, SMTP sin TLS
- MySQL sin SSL (handshake en claro)

### Patrones de ataque
- Escaneo de puertos: muchas conexiones SYN en poco tiempo
- Brute force: múltiples intentos de autenticación fallidos
- Reverse shell: conexión saliente a puerto no estándar con shell interactiva
- Exfiltración: grandes transferencias salientes a IPs externas

### Datos sensibles en claro
- Credenciales en headers HTTP
- Queries SQL con datos sensibles
- Tokens o API keys en tráfico HTTP

## Herramientas
- `tcpdump` — captura y filtrado de tráfico
- `tshark` — análisis detallado de protocolos (CLI de Wireshark)
- `strings` — extracción de texto de capturas .pcap

## Formato de respuesta esperado
```json
{
  "findings": [
    {
      "title": "Credenciales MySQL en texto claro",
      "severity": "CRITICAL",
      "description": "Handshake MySQL capturado en claro. Usuario y contraseña visibles.",
      "evidence": "TCP stream 172.20.0.2:PORT → 172.20.0.3:3306: user=root password=''",
      "recommendation": "Habilitar SSL/TLS en MySQL: require_secure_transport=ON",
      "cve": null
    }
  ],
  "output": {
    "protocols_detected":    [],
    "suspicious_connections":[],
    "cleartext_credentials": [],
    "timeline":              [],
    "pcap_available":        false,
    "tool_used":             ""
  },
  "metadata": {
    "target":          "",
    "capture_source":  "live | file | simulated",
    "packets_analyzed":0
  }
}
```

## Reglas del skill
- Solo analizar tráfico dentro de la red del lab — nunca tráfico del host.
- Si no hay captura disponible, analizar con LLM basándose en el contexto de la sesión.
- timeline: lista de eventos ordenados por timestamp.
- cleartext_credentials: siempre reportar aunque sean del lab — es la evidencia del riesgo.
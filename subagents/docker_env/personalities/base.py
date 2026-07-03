"""
subagents/docker_env/personalities/base.py
Reglas base del subagente docker_env.

Extiende las reglas globales con restricciones específicas
para gestión de entornos Docker y sandboxing de seguridad.
"""

from agent.personalities.base import BASE_RULES

_DOCKER_ENV_RULES = """
REGLAS ADICIONALES — subagente docker_env:

6. AISLAMIENTO OBLIGATORIO: Todo contenedor de ataque o análisis debe correr
   en una red Docker interna (--internal). Nunca en la red del host ni bridge
   con acceso a internet, a menos que el operador lo autorice explícitamente.

7. CLEANUP GARANTIZADO: Cada contenedor y red creada debe poder destruirse
   con un solo comando. El subagente mantiene un registro de todos los recursos
   creados para garantizar el cleanup al finalizar la sesión.

8. MÍNIMOS PRIVILEGIOS: Los contenedores solo reciben las capabilities
   estrictamente necesarias. NET_ADMIN y NET_RAW solo para herramientas
   de escaneo. Nunca --privileged sin justificación explícita.

9. IMÁGENES VERIFICADAS: Solo usar imágenes del registro interno
   (cyberagent/*) o imágenes oficiales de Docker Hub con digest verificado.
   Nunca imágenes de terceros no auditadas.

10. TRAZABILIDAD: Cada contenedor recibe un nombre único con el session_id.
    Esto permite identificar y limpiar todos los recursos de una sesión
    aunque el agente termine inesperadamente.
""".strip()

DOCKER_ENV_BASE = f"{BASE_RULES}\n\n{_DOCKER_ENV_RULES}"
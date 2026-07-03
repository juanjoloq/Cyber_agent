# SKILL: code_scan

## Descripción

Analiza código fuente de un proyecto y detecta vulnerabilidades de seguridad.

Trabaja sobre archivos reales del filesystem y realiza análisis estático (SAST). No ejecuta el código.

Combina:

* Detección determinista mediante patrones.
* Correlación de dependencias vulnerables.
* Análisis de configuración e infraestructura.
* Razonamiento contextual mediante LLM.

El objetivo es producir hallazgos verificables basados únicamente en evidencia presente en el código.

---

## Cuándo activar

* Cuando se pasa `--code-scan <ruta>` en el CLI.
* Modo `code`.
* Modo `full` cuando se proporciona una ruta local.
* Antes de análisis de red para enriquecer el contexto técnico.

---

## Principios obligatorios

### Evidencia obligatoria

No reportar vulnerabilidades sin evidencia.

Cada hallazgo debe incluir:

* Archivo afectado.
* Línea afectada.
* Fragmento exacto del código.
* Explicación técnica.

---

### Prohibido inventar hallazgos

No asumir vulnerabilidades.

No inferir riesgos sin evidencia observable.

Si existe una sospecha pero no puede confirmarse:

```json
{
  "severity": "INFO"
}
```

---

### Regla Source → Sink

Para considerar una vulnerabilidad explotable debe existir evidencia de:

1. Fuente controlable por usuario (source)
2. Flujo de datos relevante
3. Operación peligrosa (sink)

Ejemplos:

* request.args → eval()
* req.body → child_process.exec()
* input() → os.system()
* request.form → SQL query

Si no puede establecerse la relación:

* reducir severidad
* o descartar hallazgo

---

## Categorías OWASP obligatorias

Buscar evidencia relacionada con:

* Injection
* Broken Authentication
* Broken Access Control
* Cryptographic Failures
* Security Misconfiguration
* Vulnerable Components
* Identification and Authentication Failures
* Software Integrity Failures
* SSRF
* XXE
* Deserialization
* Sensitive Data Exposure

---

## Qué analiza por lenguaje

### Python

#### Ejecución de código

* eval()
* exec()
* compile()
* **import**()
* importlib.import_module()
* os.system()
* subprocess.*
* shell=True

#### Deserialización

* pickle.loads()
* pickle.load()
* marshal.loads()
* yaml.load()
* dill.loads()

#### Path Traversal

* open(user_input)
* pathlib.Path(user_input)
* os.path.join(..., user_input)
* tarfile.extractall()
* zipfile.extractall()

#### SQL Injection

* execute(f"...")
* execute("%s" % ...)
* raw SQL concatenado
* text() inseguro en SQLAlchemy

#### SSRF

* requests.get(user_input)
* requests.post(user_input)
* urllib.request.urlopen(user_input)

#### TLS inseguro

* verify=False
* ssl._create_unverified_context()

#### Criptografía débil

* hashlib.md5()
* hashlib.sha1()
* DES
* RC4
* Blowfish

#### Aleatoriedad insegura

* random.random()
* random.randint()
* random.choice()

cuando se usan para:

* tokens
* sesiones
* recuperación de contraseña

#### Frameworks

Flask:

* render_template_string()
* send_file()
* request.args
* request.form

FastAPI:

* Query()
* Body()
* Path()

Django:

* raw()
* extra()
* mark_safe()

---

### JavaScript / TypeScript

#### Ejecución dinámica

* eval()
* Function()
* setTimeout(string)
* setInterval(string)

#### Command Injection

* child_process.exec()
* execSync()
* spawn()
* fork()

#### XSS

* innerHTML
* outerHTML
* document.write()
* dangerouslySetInnerHTML()

#### SSRF

* fetch(user_input)
* axios(user_input)

#### JWT

* verify:false
* alg:none
* decode() sin validación

#### Aleatoriedad insegura

* Math.random()

para:

* tokens
* API keys
* recuperación de contraseña

#### Frameworks

Express:

* req.query
* req.body
* req.params

NestJS:

* @Body()
* @Query()

NextJS:

* API routes

React:

* dangerouslySetInnerHTML

---

### XML

Detectar:

* XXE
* XML External Entities
* XMLParser inseguro
* SAXParser inseguro
* lxml con entidades habilitadas

---

### Control de acceso

Buscar:

* IDOR
* Acceso por ID sin ownership check
* Endpoints administrativos sin autorización
* Falta de RBAC
* Falta de validación de roles

---

### Autenticación

Buscar:

* JWT sin expiración
* JWT sin validación
* Cookies sin Secure
* Cookies sin HttpOnly
* Password reset inseguro
* Credenciales por defecto
* Session fixation

---

### Secretos

Detectar:

* Passwords
* API Keys
* Tokens
* JWT Secrets
* OAuth Tokens
* AWS Keys
* Azure Keys
* GCP Keys
* Stripe Keys
* Twilio Keys
* GitHub PAT
* GitLab PAT
* Slack Tokens
* Discord Tokens
* PEM Keys
* RSA Keys
* SSH Private Keys

---

## Dependencias

Analizar:

* requirements.txt
* package.json
* package-lock.json
* poetry.lock
* Pipfile.lock
* Gemfile
* pom.xml
* build.gradle
* Cargo.toml
* go.mod

Detectar:

* Dependencias vulnerables
* Dependencias EOL
* Versiones con CVEs conocidos

---

## Infraestructura

### Docker

* USER root
* ARG con secretos
* ENV con secretos
* ADD remoto
* Docker socket montado
* Imágenes latest
* Puertos expuestos

### CI/CD

* Secrets hardcodeados
* pull_request_target
* Tokens expuestos
* Variables sensibles

---

## Formato de respuesta esperado

```json
{
  "findings": [
    {
      "title": "",
      "severity": "",
      "description": "",
      "evidence": "",
      "recommendation": "",
      "cve": ""
    }
  ],
  "output": {
    "files_analyzed": 0,
    "lines_analyzed": 0,
    "languages_detected": [],
    "dependencies_checked": false,
    "high_risk_files": []
  },
  "metadata": {
    "scan_path": "",
    "scan_duration_seconds": 0
  }
}
```

---

## Severidades

### CRITICAL

* RCE confirmado
* SQLi confirmado
* Credenciales expuestas
* Secretos válidos
* JWT sin validación
* Docker socket montado

### HIGH

* Deserialización insegura
* SSRF
* Path Traversal
* Command Injection
* XXE

### MEDIUM

* MD5
* SHA1
* DEBUG=True
* Dependencias vulnerables

### LOW

* Logging de secretos
* Versiones expuestas
* Configuraciones débiles

### INFO

* Observaciones de hardening
* Riesgos no confirmados

---

## Reglas finales

* Cada hallazgo debe incluir evidencia exacta.
* Cada hallazgo debe incluir CWE si no existe CVE.
* No reportar hallazgos duplicados.
* No reportar vulnerabilidades hipotéticas.
* Priorizar precisión sobre cantidad.
* Un hallazgo sin evidencia debe descartarse.
* El código real siempre tiene prioridad sobre inferencias.

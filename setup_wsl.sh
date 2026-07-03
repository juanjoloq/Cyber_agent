#!/bin/bash
# setup_wsl.sh
# Configura el proyecto cyber_agent en WSL/Fedora para poder
# ejecutarlo con acceso a Docker.
#
# Uso:
#   chmod +x setup_wsl.sh
#   ./setup_wsl.sh

set -e

echo "╔═══════════════════════════════════════════════╗"
echo "║     cyber_agent — Setup WSL/Fedora            ║"
echo "╚═══════════════════════════════════════════════╝"
echo ""

# ── 1. Verificar que estamos en WSL/Fedora ────────────────────
if ! grep -qi "fedora\|wsl" /etc/os-release 2>/dev/null; then
    echo "[!] Advertencia: este script está optimizado para Fedora en WSL."
    echo "    Continuando de todas formas..."
fi

# ── 2. Verificar Python 3.11+ ─────────────────────────────────
echo "[1/6] Verificando Python..."
if command -v python3 &>/dev/null; then
    PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
    echo "      Python $PYTHON_VERSION encontrado: $(which python3)"
else
    echo "[✗] Python3 no encontrado. Instalando..."
    sudo dnf install -y python3 python3-pip python3-devel
fi

# Verificar versión mínima 3.11
python3 -c "
import sys
if sys.version_info < (3, 11):
    print(f'[!] Python {sys.version_info.major}.{sys.version_info.minor} detectado.')
    print('    Se recomienda Python 3.11+')
    print('    Instalar con: sudo dnf install python3.11')
else:
    print(f'[✓] Python {sys.version_info.major}.{sys.version_info.minor} — OK')
"

# ── 3. Verificar Docker ────────────────────────────────────────
echo ""
echo "[2/6] Verificando Docker..."
if command -v docker &>/dev/null; then
    DOCKER_VERSION=$(docker --version 2>/dev/null | grep -oP '\d+\.\d+\.\d+' | head -1)
    echo "      Docker $DOCKER_VERSION: $(which docker)"

    # Verificar que el daemon está corriendo
    if docker info &>/dev/null; then
        echo "      [✓] Docker daemon activo"
    else
        echo "      [!] Docker daemon no responde."
        echo "          En WSL2 con Fedora, asegúrate de que Docker Desktop"
        echo "          está corriendo en Windows o inicia el daemon:"
        echo "          sudo systemctl start docker"
        echo "          (puede requerir: sudo systemctl enable docker)"
    fi
else
    echo "      [✗] Docker no encontrado en Fedora WSL."
    echo "      Opciones:"
    echo "      A) Instalar Docker en Fedora WSL:"
    echo "         sudo dnf install -y docker"
    echo "         sudo systemctl start docker"
    echo "         sudo usermod -aG docker \$USER"
    echo ""
    echo "      B) Usar el socket de Docker Desktop desde Windows:"
    echo "         export DOCKER_HOST=tcp://localhost:2375"
    echo "         (habilitar 'Expose daemon on tcp://localhost:2375' en Docker Desktop)"
fi

# ── 4. Instalar dependencias del sistema ──────────────────────
echo ""
echo "[3/6] Instalando dependencias del sistema..."
sudo dnf install -y \
    gcc \
    python3-devel \
    openssl-devel \
    libffi-devel \
    2>/dev/null || echo "      [!] Algunas dependencias pueden ya estar instaladas"

echo "      [✓] Dependencias del sistema OK"

# ── 5. Crear entorno virtual Python ──────────────────────────
echo ""
echo "[4/6] Configurando entorno virtual Python..."

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$PROJECT_DIR/.venv"

if [ ! -d "$VENV_DIR" ]; then
    echo "      Creando .venv en $VENV_DIR..."
    python3 -m venv "$VENV_DIR"
    echo "      [✓] Entorno virtual creado"
else
    echo "      [✓] Entorno virtual ya existe en $VENV_DIR"
fi

# Activar el entorno virtual
source "$VENV_DIR/bin/activate"

# Actualizar pip
pip install --upgrade pip --quiet
echo "      [✓] pip actualizado"

# ── 6. Instalar dependencias del proyecto ─────────────────────
echo ""
echo "[5/6] Instalando dependencias del proyecto..."

pip install -r "$PROJECT_DIR/requirements.txt" --quiet

echo "      [✓] Dependencias instaladas:"
pip list | grep -E "anthropic|requests|python-dotenv"

# ── 7. Verificar .env ─────────────────────────────────────────
echo ""
echo "[6/6] Verificando configuración..."

if [ ! -f "$PROJECT_DIR/.env" ]; then
    echo "      [!] Archivo .env no encontrado."
    echo "      Creando desde .env.example..."
    cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
    echo "      [!] IMPORTANTE: Edita $PROJECT_DIR/.env con tus credenciales LLM"
else
    echo "      [✓] .env encontrado"
fi

# Verificar variables críticas
if grep -q "ENTERPRISE_AI_KEY=tu-api-key-aqui" "$PROJECT_DIR/.env" 2>/dev/null; then
    echo "      [!] .env tiene valores de ejemplo. Actualiza tus credenciales:"
    echo "          nano $PROJECT_DIR/.env"
fi

# ── Resumen final ─────────────────────────────────────────────
echo ""
echo "╔═══════════════════════════════════════════════╗"
echo "║            Setup completado                   ║"
echo "╚═══════════════════════════════════════════════╝"
echo ""
echo "Para activar el entorno virtual en cada sesión:"
echo "  source $VENV_DIR/bin/activate"
echo ""
echo "O agregar al final de tu ~/.bashrc:"
echo "  alias cyberagent='cd $PROJECT_DIR && source .venv/bin/activate'"
echo ""
echo "Comandos de prueba:"
echo "  python main.py --target 172.20.0.3 --mode full --dry-run"
echo "  python main.py --target 172.20.0.3 --mode full"
echo ""
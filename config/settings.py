"""
config/settings.py — configuración centralizada del proyecto
Carga variables desde .env y las expone como un singleton tipado.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Cargar .env desde la raíz del proyecto
load_dotenv(Path(__file__).parent.parent / ".env")


class Settings:
    """
    Todas las variables de configuración del proyecto.
    Accesible como settings.ATRIBUTO desde cualquier módulo.
    """

    # ── LLM ──────────────────────────────────────────────────
    default_llm_provider: str = os.getenv("DEFAULT_LLM_PROVIDER", "enterprise")

    # Anthropic
    anthropic_api_key: str = os.getenv("ANTHROPIC_API_KEY", "")
    anthropic_model: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-20250514")

    # Enterprise (OpenWebUI o compatible OpenAI)
    enterprise_ai_url: str = os.getenv("ENTERPRISE_AI_URL", "")
    enterprise_ai_key: str = os.getenv("ENTERPRISE_AI_KEY", "")
    enterprise_ai_email: str = os.getenv("ENTERPRISE_AI_EMAIL", "")
    enterprise_model: str = os.getenv("ENTERPRISE_MODEL", "")

    # ── LLM params ───────────────────────────────────────────
    llm_timeout: int = int(os.getenv("LLM_TIMEOUT", "60"))
    llm_max_tokens: int = int(os.getenv("LLM_MAX_TOKENS", "4096"))
    llm_temperature: float = float(os.getenv("LLM_TEMPERATURE", "0.2"))

    # ── Proyecto ─────────────────────────────────────────────
    project_root: Path = Path(__file__).parent.parent
    memory_dir: Path = project_root / "memory"
    reports_dir: Path = project_root / "reports" / "output"
    skills_dir: Path = project_root / "skills"

    # ── Seguridad / Scope ────────────────────────────────────
    max_scope_ips: int = int(os.getenv("MAX_SCOPE_IPS", "10"))
    allow_external_targets: bool = os.getenv("ALLOW_EXTERNAL_TARGETS", "false").lower() == "true"

    # ── Debug ────────────────────────────────────────────────
    debug: bool = os.getenv("DEBUG", "false").lower() == "true"
    log_llm_calls: bool = os.getenv("LOG_LLM_CALLS", "false").lower() == "true"

    def __post_init__(self):
        # Crear directorios si no existen
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def is_valid(self) -> bool:
        """Valida que el proveedor seleccionado tiene credenciales."""
        if self.default_llm_provider == "anthropic":
            return bool(self.anthropic_api_key)
        if self.default_llm_provider == "enterprise":
            return bool(self.enterprise_ai_url and self.enterprise_ai_key)
        return False

    def __repr__(self) -> str:
        return (
            f"Settings(provider={self.default_llm_provider}, "
            f"debug={self.debug})"
        )


# Singleton — importar desde cualquier módulo con:
# from config.settings import settings
settings = Settings()

# Crear directorios al importar
settings.memory_dir.mkdir(parents=True, exist_ok=True)
settings.reports_dir.mkdir(parents=True, exist_ok=True)
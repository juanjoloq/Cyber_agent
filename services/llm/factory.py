"""
services/llm/factory.py — cliente LLM unificado
Soporta dos proveedores:
  - AnthropicLLM   → API oficial de Anthropic (claude-sonnet, etc.)
  - EnterpriseLLM  → API compatible OpenAI (OpenWebUI, innti-dev, etc.)

Uso:
    from services.llm.factory import get_llm
    llm = get_llm()                        # usa DEFAULT_LLM_PROVIDER del .env
    llm = get_llm(provider="anthropic")    # forzar proveedor específico
"""

from __future__ import annotations

import json
import os
import re
import time
from abc import ABC, abstractmethod
from typing import Any

import requests

from config.settings import settings


# ═══════════════════════════════════════════════════════════
# BASE

class BaseLLM(ABC):
    """Interfaz común para todos los proveedores LLM."""

    @abstractmethod
    def generate(self, prompt: str, system: str | None = None) -> str:
        """Genera texto libre."""
        ...

    @abstractmethod
    def generate_with_messages(
        self,
        messages: list[dict],
        system: str | None = None,
    ) -> str:
        """Genera respuesta dado un historial de mensajes."""
        ...

    def generate_json(
        self,
        prompt: str,
        fallback: dict | None = None,
        system: str | None = None,
    ) -> dict:
        """
        Genera y parsea JSON válido desde el LLM.
        Añade instrucciones al prompt para forzar salida JSON pura.
        """
        enhanced_prompt = (
            "Responde SOLO con JSON válido.\n"
            "NO expliques nada.\n"
            "NO uses markdown ni ```json.\n"
            "No incluyas texto antes ni después del JSON.\n\n"
            f"{prompt}"
        )

        raw = self.generate(enhanced_prompt, system=system)

        if settings.log_llm_calls:
            print(f"[LLM RAW] {raw[:200]}...")

        try:
            cleaned = self._extract_json(raw)
            return json.loads(cleaned)
        except Exception:
            if settings.debug:
                print(f"[LLM] Error parseando JSON:\n{raw}")
            if fallback is not None:
                return fallback
            return {"error": "invalid_json", "raw": raw}

    @staticmethod
    def _extract_json(text: str) -> str:
        """
        Extrae JSON aunque venga con texto extra o bloques ```json.
        Intenta objeto `{}` primero, luego array `[]`.
        """
        text = text.replace("```json", "").replace("```", "").strip()

        for pattern in (r"\{.*\}", r"\[.*\]"):
            match = re.search(pattern, text, re.DOTALL)
            if match:
                return match.group(0)

        return text


# ═══════════════════════════════════════════════════════════
# ANTHROPIC

class AnthropicLLM(BaseLLM):
    """
    Cliente para la API oficial de Anthropic.
    Requiere: ANTHROPIC_API_KEY en .env
    """

    API_URL = "https://api.anthropic.com/v1/messages"
    API_VERSION = "2023-06-01"

    def __init__(self) -> None:
        self.api_key = settings.anthropic_api_key
        self.model = settings.anthropic_model
        self.max_tokens = settings.llm_max_tokens
        self.timeout = settings.llm_timeout

        if not self.api_key:
            raise EnvironmentError(
                "ANTHROPIC_API_KEY no configurada en .env"
            )

    def _headers(self) -> dict:
        return {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": self.API_VERSION,
        }

    def generate(self, prompt: str, system: str | None = None) -> str:
        return self.generate_with_messages(
            messages=[{"role": "user", "content": prompt}],
            system=system,
        )

    def generate_with_messages(
        self,
        messages: list[dict],
        system: str | None = None,
    ) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": messages,
        }
        if system:
            payload["system"] = system

        response = requests.post(
            self.API_URL,
            headers=self._headers(),
            json=payload,
            timeout=self.timeout,
        )

        if response.status_code != 200:
            raise RuntimeError(
                f"Anthropic API error {response.status_code}: {response.text}"
            )

        data = response.json()
        return data["content"][0]["text"]


# ═══════════════════════════════════════════════════════════
# ENTERPRISE (OpenWebUI / OpenAI-compatible)

class EnterpriseLLM(BaseLLM):
    """
    Cliente para APIs compatibles con OpenAI (OpenWebUI, innti-dev, etc.).
    Requiere: ENTERPRISE_AI_URL, ENTERPRISE_AI_KEY, ENTERPRISE_AI_EMAIL en .env
    """

    def __init__(self) -> None:
        self.base_url = settings.enterprise_ai_url
        self.api_key = settings.enterprise_ai_key
        self.email = settings.enterprise_ai_email
        self.model = settings.enterprise_model
        self.timeout = settings.llm_timeout

        if not self.base_url or not self.api_key:
            raise EnvironmentError(
                "ENTERPRISE_AI_URL o ENTERPRISE_AI_KEY no configuradas en .env"
            )

    def _headers(self) -> dict:
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        if self.email:
            headers["X-OpenWebUI-User-Email"] = self.email
        return headers

    def _build_messages(
        self,
        messages: list[dict],
        system: str | None,
    ) -> list[dict]:
        """Prepend system message si se proporciona."""
        if not system:
            return messages
        return [{"role": "system", "content": system}, *messages]

    def generate(self, prompt: str, system: str | None = None) -> str:
        return self.generate_with_messages(
            messages=[{"role": "user", "content": prompt}],
            system=system,
        )

    def generate_with_messages(
        self,
        messages: list[dict],
        system: str | None = None,
    ) -> str:
        payload = {
            "model": self.model,
            "messages": self._build_messages(messages, system),
        }

        response = requests.post(
            self.base_url,
            headers=self._headers(),
            json=payload,
            timeout=self.timeout,
        )

        if response.status_code != 200:
            raise RuntimeError(
                f"Enterprise LLM error {response.status_code}: {response.text}"
            )

        data = response.json()
        return data["choices"][0]["message"]["content"]


# ═══════════════════════════════════════════════════════════
# FACTORY

_PROVIDERS: dict[str, type[BaseLLM]] = {
    "anthropic": AnthropicLLM,
    "enterprise": EnterpriseLLM,
}


def get_llm(provider: str | None = None) -> BaseLLM:
    """
    Retorna una instancia del LLM solicitado.

    Args:
        provider: "anthropic" | "enterprise" | None (usa DEFAULT_LLM_PROVIDER del .env)

    Returns:
        Instancia de BaseLLM lista para usar.

    Raises:
        ValueError: si el proveedor no está soportado.
        EnvironmentError: si faltan variables de entorno.
    """
    resolved = provider or settings.default_llm_provider

    if resolved not in _PROVIDERS:
        raise ValueError(
            f"Proveedor '{resolved}' no soportado. "
            f"Opciones: {list(_PROVIDERS.keys())}"
        )

    return _PROVIDERS[resolved]()
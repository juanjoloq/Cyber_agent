"""
agent/scope_guard.py
Guardián de scope — valida que CADA acción esté dentro del target autorizado.
Es la capa de seguridad más importante del sistema:
ningún subagente puede ejecutar sin pasar por este validador.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import NamedTuple


# ═══════════════════════════════════════════════════════════
# TIPOS
# ═══════════════════════════════════════════════════════════

class ValidationResult(NamedTuple):
    allowed: bool
    reason: str


@dataclass
class ScopeGuard:
    """
    Valida que IPs, dominios y acciones estén dentro del scope autorizado.

    Uso:
        guard = ScopeGuard(targets=["192.168.1.0/24", "example.com"])
        result = guard.validate_target("192.168.1.50")
        if not result.allowed:
            raise PermissionError(result.reason)
    """

    targets: list[str] = field(default_factory=list)
    """IPs, rangos CIDR o dominios autorizados."""

    extra_scope: list[str] = field(default_factory=list)
    """Scope adicional pasado por el operador en runtime."""

    _networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, init=False, repr=False
    )
    _domains: list[str] = field(
        default_factory=list, init=False, repr=False
    )

    def __post_init__(self) -> None:
        all_targets = self.targets + self.extra_scope
        for t in all_targets:
            self._register(t.strip())

    def _register(self, target: str) -> None:
        """Clasifica y registra un target como red o dominio."""
        try:
            # Intentar parsear como red/IP
            network = ipaddress.ip_network(target, strict=False)
            self._networks.append(network)
        except ValueError:
            # Tratar como dominio
            domain = target.lower().lstrip("*.")
            if domain and domain not in self._domains:
                self._domains.append(domain)

    def add_target(self, target: str) -> None:
        """Agrega un target al scope en tiempo de ejecución."""
        self._register(target.strip())

    # ── Validaciones ─────────────────────────────────────────

    def validate_target(self, target: str) -> ValidationResult:
        """
        Valida si una IP o dominio está dentro del scope.

        Args:
            target: IP, CIDR o nombre de dominio a validar.

        Returns:
            ValidationResult(allowed, reason)
        """
        target = target.strip()

        if not target:
            return ValidationResult(False, "Target vacío.")

        # Targets locales permitidos siempre — análisis de código sin red
        if target.lower() in ("localhost", "local", "127.0.0.1", "::1"):
            return ValidationResult(True, f"Target local '{target}' permitido para análisis sin red.")

        # Intentar como IP primero
        try:
            ip = ipaddress.ip_address(target)
            return self._validate_ip(ip, target)
        except ValueError:
            pass

        # Intentar como CIDR
        try:
            network = ipaddress.ip_network(target, strict=False)
            return self._validate_network(network, target)
        except ValueError:
            pass

        # Tratar como dominio
        return self._validate_domain(target)

    def validate_action(self, action: str, target: str) -> ValidationResult:
        """
        Valida si una acción sobre un target está permitida.
        Punto de entrada principal para subagentes.

        Args:
            action: Nombre de la acción (ej: "port_scan", "exploit")
            target: IP o dominio sobre el que se ejecutará la acción.

        Returns:
            ValidationResult(allowed, reason)
        """
        # Primero validar el target
        target_result = self.validate_target(target)
        if not target_result.allowed:
            return ValidationResult(
                False,
                f"Acción '{action}' rechazada: {target_result.reason}",
            )

        # Validaciones específicas por tipo de acción
        if action in _DESTRUCTIVE_ACTIONS:
            return ValidationResult(
                False,
                f"Acción '{action}' está clasificada como destructiva "
                "y no está permitida en este modo.",
            )

        return ValidationResult(True, f"Acción '{action}' sobre '{target}' autorizada.")

    def is_empty(self) -> bool:
        """True si no hay ningún target registrado en el scope."""
        return not self._networks and not self._domains

    def summary(self) -> dict:
        """Resumen del scope actual para logging."""
        return {
            "networks": [str(n) for n in self._networks],
            "domains": self._domains,
            "total": len(self._networks) + len(self._domains),
        }

    # ── Helpers privados ──────────────────────────────────────

    def _validate_ip(
        self,
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        original: str,
    ) -> ValidationResult:
        if not self._networks and not self._domains:
            return ValidationResult(
                False, "Scope vacío. Define al menos un target autorizado."
            )
        for network in self._networks:
            if ip in network:
                return ValidationResult(True, f"IP {original} dentro de {network}.")
        return ValidationResult(
            False,
            f"IP {original} fuera del scope autorizado. "
            f"Redes permitidas: {[str(n) for n in self._networks]}",
        )

    def _validate_network(
        self,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        original: str,
    ) -> ValidationResult:
        for allowed in self._networks:
            if network.subnet_of(allowed):  # type: ignore[arg-type]
                return ValidationResult(True, f"Red {original} dentro de {allowed}.")
        return ValidationResult(
            False, f"Red {original} fuera del scope autorizado."
        )

    def _validate_domain(self, domain: str) -> ValidationResult:
        domain = domain.lower()

        # Quitar subdominios para validar el dominio raíz
        parts = domain.split(".")
        for i in range(len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in self._domains:
                return ValidationResult(
                    True, f"Dominio {domain} dentro del scope ({candidate})."
                )

        if not self._domains and not self._networks:
            return ValidationResult(
                False, "Scope vacío. Define al menos un target autorizado."
            )

        return ValidationResult(
            False,
            f"Dominio '{domain}' fuera del scope autorizado. "
            f"Dominios permitidos: {self._domains}",
        )


# ═══════════════════════════════════════════════════════════
# CONSTANTES
# ═══════════════════════════════════════════════════════════

_DESTRUCTIVE_ACTIONS: frozenset[str] = frozenset({
    "rm_data",
    "wipe_disk",
    "drop_database",
    "destroy_container",
    "dos_attack",
    "ransomware_simulate",
})
"""Acciones que nunca se permiten, independientemente del scope."""
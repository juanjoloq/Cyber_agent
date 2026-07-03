"""
audit/__init__.py
Pipeline de auditoría interno — corre automáticamente al final de cada sesión.

Uso:
    from audit import AuditScanner, AuditReporter

    scanner  = AuditScanner(memory=memory)
    report   = scanner.scan()
    reporter = AuditReporter(memory=memory)
    path, summary = await reporter.generate(report)
"""

from audit.scanner import AuditScanner, AuditReport, AuditAlert, AlertLevel
from audit.reporter import AuditReporter

__all__ = [
    "AuditScanner",
    "AuditReporter",
    "AuditReport",
    "AuditAlert",
    "AlertLevel",
]
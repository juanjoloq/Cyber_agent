"""
tools/__init__.py
Capa de herramientas deterministas — cero LLM.

Todas las tools son wrappers sobre binarios del sistema o
transformaciones de datos puras. No hacen llamadas al LLM.

Uso:
    from tools import NmapRunner, DockerManager, FileManager
    from tools import DiffParser, ReportBuilder
"""

from tools.nmap_runner    import NmapRunner, NmapResult, HostResult, ServiceInfo
from tools.docker_manager import DockerManager, SandboxEnvironment, ContainerInfo, ExecResult
from tools.file_manager   import FileManager
from tools.diff_parser    import DiffParser, ParsedDiff, FileDiff
from tools.report_builder import ReportBuilder, ReportData, ReportMeta

__all__ = [
    # Nmap
    "NmapRunner", "NmapResult", "HostResult", "ServiceInfo",
    # Docker
    "DockerManager", "SandboxEnvironment", "ContainerInfo", "ExecResult",
    # File
    "FileManager",
    # Diff
    "DiffParser", "ParsedDiff", "FileDiff",
    # Report
    "ReportBuilder", "ReportData", "ReportMeta",
]
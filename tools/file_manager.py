"""
tools/file_manager.py
FileManager — operaciones de sistema de archivos para el agente.

Responsabilidades:
  - Leer y escribir evidencias, outputs y reportes.
  - Crear la estructura de directorios de una sesión.
  - Listar, mover y eliminar archivos de trabajo.

Código 100% determinista — cero LLM.
Todas las operaciones son relativas a la raíz del proyecto
para evitar escrituras fuera del directorio de trabajo.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.settings import settings


class FileManager:
    """
    Gestiona los archivos de una sesión de análisis.

    Uso:
        fm = FileManager(session_id="abc123")
        fm.write_evidence("nmap_output.txt", raw_output)
        fm.write_json("findings.json", findings_list)
        content = fm.read("nmap_output.txt")
    """

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.session_dir = settings.reports_dir / session_id
        self.evidence_dir = self.session_dir / "evidence"
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    # ── Escritura ─────────────────────────────────────────────

    def write_evidence(self, filename: str, content: str) -> Path:
        """
        Escribe un archivo de evidencia cruda (output de herramienta).
        Lo almacena en session_dir/evidence/<filename>.

        Args:
            filename: Nombre del archivo (ej: "nmap_scan.txt")
            content:  Contenido de texto a escribir.

        Returns:
            Path del archivo creado.
        """
        path = self._safe_path(self.evidence_dir, filename)
        path.write_text(content, encoding="utf-8")
        return path

    def write_json(self, filename: str, data: Any) -> Path:
        """
        Serializa y escribe datos JSON en la carpeta de sesión.

        Args:
            filename: Nombre del archivo (ej: "findings.json")
            data:     Objeto serializable a JSON.

        Returns:
            Path del archivo creado.
        """
        path = self._safe_path(self.session_dir, filename)
        path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        return path

    def write_report(self, content: str, extension: str = "md") -> Path:
        """
        Escribe el reporte final de la sesión.

        Args:
            content:   Contenido del reporte.
            extension: Extensión del archivo ("md" o "html").

        Returns:
            Path del reporte.
        """
        filename = f"report_{self.session_id}.{extension}"
        path = self.session_dir / filename
        path.write_text(content, encoding="utf-8")
        return path

    # ── Lectura ───────────────────────────────────────────────

    def read(self, filename: str, subdir: str = "") -> str:
        """
        Lee un archivo de la sesión.

        Args:
            filename: Nombre del archivo.
            subdir:   Subdirectorio dentro de session_dir ("evidence", etc.)

        Returns:
            Contenido del archivo como string.

        Raises:
            FileNotFoundError: si el archivo no existe.
        """
        base = self.session_dir / subdir if subdir else self.session_dir
        path = self._safe_path(base, filename)

        if not path.exists():
            raise FileNotFoundError(f"Archivo no encontrado: {path}")

        return path.read_text(encoding="utf-8")

    def read_json(self, filename: str, subdir: str = "") -> Any:
        """
        Lee y parsea un archivo JSON de la sesión.

        Returns:
            Objeto Python deserializado.

        Raises:
            FileNotFoundError: si el archivo no existe.
            json.JSONDecodeError: si el contenido no es JSON válido.
        """
        content = self.read(filename, subdir)
        return json.loads(content)

    def read_evidence(self, filename: str) -> str:
        """Atajo para leer un archivo de evidencia."""
        return self.read(filename, subdir="evidence")

    # ── Listado ───────────────────────────────────────────────

    def list_evidence(self) -> list[Path]:
        """Retorna todos los archivos de evidencia de la sesión."""
        return sorted(self.evidence_dir.iterdir()) if self.evidence_dir.exists() else []

    def list_session_files(self) -> list[Path]:
        """Retorna todos los archivos en el directorio de sesión."""
        return sorted(
            p for p in self.session_dir.rglob("*") if p.is_file()
        )

    # ── Utilidades ────────────────────────────────────────────

    def exists(self, filename: str, subdir: str = "") -> bool:
        """Verifica si un archivo existe en la sesión."""
        base = self.session_dir / subdir if subdir else self.session_dir
        return (base / filename).exists()

    def delete(self, filename: str, subdir: str = "") -> bool:
        """
        Elimina un archivo de la sesión.

        Returns:
            True si se eliminó, False si no existía.
        """
        base = self.session_dir / subdir if subdir else self.session_dir
        path = self._safe_path(base, filename)
        if path.exists():
            path.unlink()
            return True
        return False

    def archive_session(self) -> Path:
        """
        Comprime la carpeta de sesión en un .zip.
        Útil para exportar evidencias completas.

        Returns:
            Path del archivo .zip creado.
        """
        archive_name = f"session_{self.session_id}_{_timestamp()}"
        archive_path = settings.reports_dir / archive_name
        shutil.make_archive(str(archive_path), "zip", self.session_dir)
        return archive_path.with_suffix(".zip")

    def session_size_kb(self) -> float:
        """Retorna el tamaño total de los archivos de la sesión en KB."""
        total = sum(
            p.stat().st_size
            for p in self.session_dir.rglob("*")
            if p.is_file()
        )
        return round(total / 1024, 2)

    # ── Helpers privados ──────────────────────────────────────

    @staticmethod
    def _safe_path(base: Path, filename: str) -> Path:
        """
        Construye una ruta segura evitando path traversal.
        Lanza ValueError si el filename intenta salir del directorio base.
        """
        # Normalizar: quitar separadores al inicio
        clean = Path(filename).name
        if clean != filename and ".." in filename:
            raise ValueError(
                f"Nombre de archivo inseguro (posible path traversal): '{filename}'"
            )
        return base / clean


# ── Helper de módulo ──────────────────────────────────────────

def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
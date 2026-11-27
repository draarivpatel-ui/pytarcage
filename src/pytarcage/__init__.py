"""pytarcage: zero-dependency tar security inspection and safe extraction.

Typical use::

    from pytarcage import inspect_tar, extract_tar

    report = inspect_tar("archive.tar.gz")
    if report.safe:
        result = extract_tar("archive.tar.gz", "private-empty-directory")
"""

from __future__ import annotations

from .core import audit_tar, inspect_tar, list_tar_entries, parse_tar, validate_tar_path
from .errors import (
    ERROR_CODES,
    TarCageError,
    TarExtractionError,
    TarFormatError,
    TarInputError,
    TarLinkError,
    TarOptionError,
    TarPathError,
    TarResourceError,
)
from .extract import extract_tar
from .models import (
    ExtractedFile,
    ExtractionReport,
    Finding,
    TarEntry,
    TarPolicy,
    TarReport,
    TarStats,
)

__version__ = "1.0.0"

__all__ = [
    "ERROR_CODES",
    "ExtractedFile",
    "ExtractionReport",
    "Finding",
    "TarCageError",
    "TarEntry",
    "TarExtractionError",
    "TarFormatError",
    "TarInputError",
    "TarLinkError",
    "TarOptionError",
    "TarPathError",
    "TarPolicy",
    "TarReport",
    "TarResourceError",
    "TarStats",
    "__version__",
    "audit_tar",
    "extract_tar",
    "inspect_tar",
    "list_tar_entries",
    "parse_tar",
    "validate_tar_path",
]

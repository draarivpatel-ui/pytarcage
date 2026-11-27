"""Public policy, entry, finding, and report models for pytarcage."""

from __future__ import annotations

import math
from collections import namedtuple
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from .errors import INVALID_OPTIONS, TarOptionError

DEFAULT_MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_ENTRY_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 1000
DEFAULT_MAX_DEPTH = 20
DEFAULT_MAX_PATH_LENGTH = 512
DEFAULT_MAX_COMPONENT_LENGTH = 255
DEFAULT_MAX_COMPRESSION_RATIO = 100.0
DEFAULT_MAX_METADATA_BYTES = 1024 * 1024


def _fail_options(message: str, value: object) -> None:
    raise TarOptionError(INVALID_OPTIONS, message, repr(value))


def _positive_int(value: object, key: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        _fail_options(key + " must be a positive integer", value)
    return int(value)


def _nonnegative_int(value: object, key: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _fail_options(key + " must be a non-negative integer", value)
    return int(value)


def _ratio(value: object, key: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail_options(key + " must be a finite number greater than or equal to 1", value)
    result = float(value)
    if math.isnan(result) or math.isinf(result) or result < 1.0:
        _fail_options(key + " must be a finite number greater than or equal to 1", value)
    return result


def _boolean(value: object, key: str) -> bool:
    if not isinstance(value, bool):
        _fail_options(key + " must be a boolean", value)
    return value


_POLICY_FIELD_NAMES = (
    "max_compressed_bytes",
    "max_uncompressed_bytes",
    "max_entry_bytes",
    "max_entries",
    "max_depth",
    "max_path_length",
    "max_component_length",
    "max_compression_ratio",
    "max_metadata_bytes",
    "allow_symlinks",
    "allow_hardlinks",
    "allow_special_files",
    "allow_special_mode_bits",
    "reject_duplicates",
    "case_insensitive_duplicates",
    "strict_eof",
    "overwrite",
    "preserve_permissions",
)
_TarPolicyBase = namedtuple("_TarPolicyBase", _POLICY_FIELD_NAMES)


class TarPolicy(_TarPolicyBase):
    """Immutable fail-closed archive inspection and extraction policy."""

    __slots__ = ()

    def __new__(
        cls,
        max_compressed_bytes: int = DEFAULT_MAX_COMPRESSED_BYTES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_path_length: int = DEFAULT_MAX_PATH_LENGTH,
        max_component_length: int = DEFAULT_MAX_COMPONENT_LENGTH,
        max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
        max_metadata_bytes: int = DEFAULT_MAX_METADATA_BYTES,
        allow_symlinks: bool = False,
        allow_hardlinks: bool = False,
        allow_special_files: bool = False,
        allow_special_mode_bits: bool = False,
        reject_duplicates: bool = True,
        case_insensitive_duplicates: bool = True,
        strict_eof: bool = True,
        overwrite: bool = False,
        preserve_permissions: bool = False,
    ):
        values = {
            "max_compressed_bytes": max_compressed_bytes,
            "max_uncompressed_bytes": max_uncompressed_bytes,
            "max_entry_bytes": max_entry_bytes,
            "max_entries": max_entries,
            "max_depth": max_depth,
            "max_path_length": max_path_length,
            "max_component_length": max_component_length,
            "max_compression_ratio": max_compression_ratio,
            "max_metadata_bytes": max_metadata_bytes,
            "allow_symlinks": allow_symlinks,
            "allow_hardlinks": allow_hardlinks,
            "allow_special_files": allow_special_files,
            "allow_special_mode_bits": allow_special_mode_bits,
            "reject_duplicates": reject_duplicates,
            "case_insensitive_duplicates": case_insensitive_duplicates,
            "strict_eof": strict_eof,
            "overwrite": overwrite,
            "preserve_permissions": preserve_permissions,
        }
        for key in (
            "max_compressed_bytes",
            "max_uncompressed_bytes",
            "max_entry_bytes",
            "max_entries",
            "max_depth",
            "max_path_length",
            "max_component_length",
            "max_metadata_bytes",
        ):
            values[key] = _positive_int(values[key], key)
        values["max_compression_ratio"] = _ratio(values["max_compression_ratio"], "max_compression_ratio")
        for key in (
            "allow_symlinks",
            "allow_hardlinks",
            "allow_special_files",
            "allow_special_mode_bits",
            "reject_duplicates",
            "case_insensitive_duplicates",
            "strict_eof",
            "overwrite",
            "preserve_permissions",
        ):
            values[key] = _boolean(values[key], key)
        if values["max_component_length"] > values["max_path_length"]:
            _fail_options("max_component_length must not exceed max_path_length", values["max_component_length"])
        return _TarPolicyBase.__new__(cls, *[values[key] for key in _POLICY_FIELD_NAMES])

    @classmethod
    def _make(cls, iterable):
        return cls(*iterable)

    def _replace(self, **updates):
        unknown = set(updates) - set(_POLICY_FIELD_NAMES)
        if unknown:
            raise ValueError("Got unexpected field names: " + repr(sorted(unknown)))
        values = self._asdict()
        values.update(updates)
        return type(self)(**values)

    def replace(self, **updates):
        """Return a validated copy with selected policy fields replaced."""

        return self._replace(**updates)


@dataclass(frozen=True)
class Finding:
    """One machine readable inspection finding."""

    code: str
    message: str
    severity: str = "error"
    entry_index: Optional[int] = None
    entry_name: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.entry_index is not None:
            output["entry_index"] = self.entry_index
        if self.entry_name is not None:
            output["entry_name"] = self.entry_name
        return output


@dataclass(frozen=True)
class TarEntry:
    """Public immutable view of one normalized tar member header."""

    index: int
    name: str
    normalized_name: str
    path_segments: Tuple[str, ...]
    typeflag: str
    kind: str
    size: int
    mode: int
    uid: int
    gid: int
    mtime: int
    linkname: str
    link_segments: Tuple[str, ...]
    format: str
    header_offset: int
    data_offset: int
    devmajor: int
    devminor: int
    checksum: int
    uses_pax: bool
    uses_gnu_longname: bool
    uses_gnu_longlink: bool
    pax_keys: Tuple[str, ...]
    uname: str = ""
    gname: str = ""

    @property
    def directory(self) -> bool:
        return self.kind == "directory"

    @property
    def regular_file(self) -> bool:
        return self.kind == "file"

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {}
        for key, value in self.__dict__.items():
            if isinstance(value, tuple):
                value = list(value)
            output[key] = value
        output["directory"] = self.directory
        output["regular_file"] = self.regular_file
        return output


@dataclass(frozen=True)
class TarStats:
    """Aggregate archive measurements."""

    entries: int
    files: int
    directories: int
    symlinks: int
    hardlinks: int
    special_files: int
    compressed_bytes: int
    uncompressed_bytes: int
    entry_bytes: int
    metadata_bytes: int
    compression_ratio: float
    maximum_entry_size: int
    source_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class TarReport:
    """Structured result of archive inspection."""

    safe: bool
    format: str
    compression: str
    entries: Tuple[TarEntry, ...]
    findings: Tuple[Finding, ...]
    stats: TarStats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "format": self.format,
            "compression": self.compression,
            "entries": [entry.to_dict() for entry in self.entries],
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
        }


@dataclass(frozen=True)
class ExtractedFile:
    """One file written or planned by extraction."""

    name: str
    path: str
    bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class ExtractionReport:
    """Result of a completed or dry-run safe extraction."""

    target_dir: str
    dry_run: bool
    entries_written: int
    files_written: int
    directories_created: int
    links_created: int
    bytes_written: int
    files: Tuple[ExtractedFile, ...]
    directories: Tuple[str, ...]
    links: Tuple[str, ...]
    skipped: Tuple[str, ...]
    report: TarReport

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_dir": self.target_dir,
            "dry_run": self.dry_run,
            "entries_written": self.entries_written,
            "files_written": self.files_written,
            "directories_created": self.directories_created,
            "links_created": self.links_created,
            "bytes_written": self.bytes_written,
            "files": [item.to_dict() for item in self.files],
            "directories": list(self.directories),
            "links": list(self.links),
            "skipped": list(self.skipped),
            "report": self.report.to_dict(),
        }


__all__ = [
    "DEFAULT_MAX_COMPONENT_LENGTH",
    "DEFAULT_MAX_COMPRESSED_BYTES",
    "DEFAULT_MAX_COMPRESSION_RATIO",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_ENTRY_BYTES",
    "DEFAULT_MAX_METADATA_BYTES",
    "DEFAULT_MAX_PATH_LENGTH",
    "DEFAULT_MAX_UNCOMPRESSED_BYTES",
    "ExtractedFile",
    "ExtractionReport",
    "Finding",
    "TarEntry",
    "TarPolicy",
    "TarReport",
    "TarStats",
]

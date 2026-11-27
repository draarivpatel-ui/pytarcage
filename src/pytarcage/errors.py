"""Stable machine readable error surface for pytarcage."""

from __future__ import annotations

from typing import Optional, Tuple

INVALID_INPUT = "PYTARCAGE_INVALID_INPUT"
INVALID_OPTIONS = "PYTARCAGE_INVALID_OPTIONS"
MALFORMED_TAR = "PYTARCAGE_MALFORMED_TAR"
TRUNCATED = "PYTARCAGE_TRUNCATED"
CHECKSUM_MISMATCH = "PYTARCAGE_CHECKSUM_MISMATCH"
UNSUPPORTED_FORMAT = "PYTARCAGE_UNSUPPORTED_FORMAT"
UNSUPPORTED_TYPEFLAG = "PYTARCAGE_UNSUPPORTED_TYPEFLAG"
PAX_MALFORMED = "PYTARCAGE_PAX_MALFORMED"
PAX_CONFLICT = "PYTARCAGE_PAX_CONFLICT"
METADATA_LIMIT = "PYTARCAGE_METADATA_LIMIT"
EOF_GARBAGE = "PYTARCAGE_EOF_GARBAGE"
COMPRESSION_FORMAT = "PYTARCAGE_COMPRESSION_FORMAT"
DECOMPRESSION_ERROR = "PYTARCAGE_DECOMPRESSION_ERROR"
COMPRESSED_LIMIT = "PYTARCAGE_COMPRESSED_LIMIT"
UNCOMPRESSED_LIMIT = "PYTARCAGE_UNCOMPRESSED_LIMIT"
ENTRY_LIMIT = "PYTARCAGE_ENTRY_LIMIT"
ENTRY_SIZE_LIMIT = "PYTARCAGE_ENTRY_SIZE_LIMIT"
RATIO_LIMIT = "PYTARCAGE_RATIO_LIMIT"
DEPTH_LIMIT = "PYTARCAGE_DEPTH_LIMIT"
PATH_LENGTH_LIMIT = "PYTARCAGE_PATH_LENGTH_LIMIT"
COMPONENT_LENGTH_LIMIT = "PYTARCAGE_COMPONENT_LENGTH_LIMIT"
EMPTY_PATH = "PYTARCAGE_EMPTY_PATH"
PATH_TRAVERSAL = "PYTARCAGE_PATH_TRAVERSAL"
ABSOLUTE_PATH = "PYTARCAGE_ABSOLUTE_PATH"
DRIVE_PATH = "PYTARCAGE_DRIVE_PATH"
UNC_PATH = "PYTARCAGE_UNC_PATH"
CONTROL_CHARACTER = "PYTARCAGE_CONTROL_CHARACTER"
INVALID_ENCODING = "PYTARCAGE_INVALID_ENCODING"
BACKSLASH_PATH = "PYTARCAGE_BACKSLASH_PATH"
EMPTY_PATH_SEGMENT = "PYTARCAGE_EMPTY_PATH_SEGMENT"
RESERVED_NAME = "PYTARCAGE_RESERVED_NAME"
TRAILING_DOT_OR_SPACE = "PYTARCAGE_TRAILING_DOT_OR_SPACE"
DUPLICATE_PATH = "PYTARCAGE_DUPLICATE_PATH"
FILE_DIRECTORY_COLLISION = "PYTARCAGE_FILE_DIRECTORY_COLLISION"
SYMLINK = "PYTARCAGE_SYMLINK"
HARDLINK = "PYTARCAGE_HARDLINK"
LINK_ESCAPE = "PYTARCAGE_LINK_ESCAPE"
LINK_CYCLE = "PYTARCAGE_LINK_CYCLE"
SPECIAL_FILE = "PYTARCAGE_SPECIAL_FILE"
MODE_BITS = "PYTARCAGE_MODE_BITS"
EXTRACTION_REFUSED = "PYTARCAGE_EXTRACTION_REFUSED"
EXTRACTION_SYMLINK = "PYTARCAGE_EXTRACTION_SYMLINK"
EXTRACTION_COLLISION = "PYTARCAGE_EXTRACTION_COLLISION"
EXTRACTION_OVERWRITE = "PYTARCAGE_EXTRACTION_OVERWRITE"
EXTRACTION_FAILED = "PYTARCAGE_EXTRACTION_FAILED"
SOURCE_CHANGED = "PYTARCAGE_SOURCE_CHANGED"

ERROR_CODES: Tuple[str, ...] = (
    INVALID_INPUT,
    INVALID_OPTIONS,
    MALFORMED_TAR,
    TRUNCATED,
    CHECKSUM_MISMATCH,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPEFLAG,
    PAX_MALFORMED,
    PAX_CONFLICT,
    METADATA_LIMIT,
    EOF_GARBAGE,
    COMPRESSION_FORMAT,
    DECOMPRESSION_ERROR,
    COMPRESSED_LIMIT,
    UNCOMPRESSED_LIMIT,
    ENTRY_LIMIT,
    ENTRY_SIZE_LIMIT,
    RATIO_LIMIT,
    DEPTH_LIMIT,
    PATH_LENGTH_LIMIT,
    COMPONENT_LENGTH_LIMIT,
    EMPTY_PATH,
    PATH_TRAVERSAL,
    ABSOLUTE_PATH,
    DRIVE_PATH,
    UNC_PATH,
    CONTROL_CHARACTER,
    INVALID_ENCODING,
    BACKSLASH_PATH,
    EMPTY_PATH_SEGMENT,
    RESERVED_NAME,
    TRAILING_DOT_OR_SPACE,
    DUPLICATE_PATH,
    FILE_DIRECTORY_COLLISION,
    SYMLINK,
    HARDLINK,
    LINK_ESCAPE,
    LINK_CYCLE,
    SPECIAL_FILE,
    MODE_BITS,
    EXTRACTION_REFUSED,
    EXTRACTION_SYMLINK,
    EXTRACTION_COLLISION,
    EXTRACTION_OVERWRITE,
    EXTRACTION_FAILED,
    SOURCE_CHANGED,
)


class TarCageError(Exception):
    """Base class for every expected pytarcage failure.

    Callers must branch on :attr:`code`, never on the human readable message.
    """

    __slots__ = ("code", "message", "entry_name", "findings")

    def __init__(
        self,
        code: str,
        message: str,
        entry_name: Optional[str] = None,
        findings: Tuple[object, ...] = (),
    ) -> None:
        self.code = code
        self.message = message
        self.entry_name = entry_name
        self.findings = findings
        super().__init__("{}: {}".format(code, message))

    def __str__(self) -> str:
        return "{}: {}".format(self.code, self.message)


class TarInputError(TarCageError):
    """Invalid caller input or an unreadable source."""


class TarOptionError(TarCageError):
    """Invalid policy or option configuration."""


class TarFormatError(TarCageError):
    """Malformed, truncated, conflicting, or unsupported archive syntax."""


class TarPathError(TarCageError):
    """Unsafe or invalid archive member path."""


class TarLinkError(TarCageError):
    """Unsafe or invalid archive link."""


class TarResourceError(TarCageError):
    """A configured byte, count, ratio, or metadata limit was exceeded."""


class TarExtractionError(TarCageError):
    """Extraction was refused or failed safely."""


_ERROR_CLASS_BY_PREFIX = {
    "PYTARCAGE_INVALID_INPUT": TarInputError,
    "PYTARCAGE_INVALID_OPTIONS": TarOptionError,
    "PYTARCAGE_COMPRESSED_LIMIT": TarResourceError,
    "PYTARCAGE_UNCOMPRESSED_LIMIT": TarResourceError,
    "PYTARCAGE_ENTRY_LIMIT": TarResourceError,
    "PYTARCAGE_ENTRY_SIZE_LIMIT": TarResourceError,
    "PYTARCAGE_RATIO_LIMIT": TarResourceError,
    "PYTARCAGE_DEPTH_LIMIT": TarResourceError,
    "PYTARCAGE_PATH_LENGTH_LIMIT": TarResourceError,
    "PYTARCAGE_COMPONENT_LENGTH_LIMIT": TarResourceError,
    "PYTARCAGE_METADATA_LIMIT": TarResourceError,
    "PYTARCAGE_EMPTY_PATH": TarPathError,
    "PYTARCAGE_PATH_TRAVERSAL": TarPathError,
    "PYTARCAGE_ABSOLUTE_PATH": TarPathError,
    "PYTARCAGE_DRIVE_PATH": TarPathError,
    "PYTARCAGE_UNC_PATH": TarPathError,
    "PYTARCAGE_CONTROL_CHARACTER": TarPathError,
    "PYTARCAGE_INVALID_ENCODING": TarPathError,
    "PYTARCAGE_BACKSLASH_PATH": TarPathError,
    "PYTARCAGE_EMPTY_PATH_SEGMENT": TarPathError,
    "PYTARCAGE_RESERVED_NAME": TarPathError,
    "PYTARCAGE_TRAILING_DOT_OR_SPACE": TarPathError,
    "PYTARCAGE_DUPLICATE_PATH": TarPathError,
    "PYTARCAGE_FILE_DIRECTORY_COLLISION": TarPathError,
    "PYTARCAGE_SYMLINK": TarLinkError,
    "PYTARCAGE_HARDLINK": TarLinkError,
    "PYTARCAGE_LINK_ESCAPE": TarLinkError,
    "PYTARCAGE_LINK_CYCLE": TarLinkError,
    "PYTARCAGE_EXTRACTION_REFUSED": TarExtractionError,
    "PYTARCAGE_EXTRACTION_SYMLINK": TarExtractionError,
    "PYTARCAGE_EXTRACTION_COLLISION": TarExtractionError,
    "PYTARCAGE_EXTRACTION_OVERWRITE": TarExtractionError,
    "PYTARCAGE_EXTRACTION_FAILED": TarExtractionError,
}


def error_class_for_code(code: str):
    """Return the most specific public error class for *code*."""

    cls = _ERROR_CLASS_BY_PREFIX.get(code)
    if cls is not None:
        return cls
    if code.startswith("PYTARCAGE_EXTRACTION"):
        return TarExtractionError
    if code.startswith("PYTARCAGE_PATH"):
        return TarPathError
    if code.startswith("PYTARCAGE_LINK"):
        return TarLinkError
    if code in (COMPRESSED_LIMIT, UNCOMPRESSED_LIMIT, ENTRY_LIMIT, ENTRY_SIZE_LIMIT, RATIO_LIMIT, METADATA_LIMIT):
        return TarResourceError
    return TarFormatError


def raise_typed(code: str, message: str, entry_name: Optional[str] = None) -> None:
    """Raise the most specific error class available for *code*."""

    raise error_class_for_code(code)(code, message, entry_name)


__all__ = [
    "ABSOLUTE_PATH",
    "BACKSLASH_PATH",
    "CHECKSUM_MISMATCH",
    "COMPONENT_LENGTH_LIMIT",
    "COMPRESSED_LIMIT",
    "COMPRESSION_FORMAT",
    "CONTROL_CHARACTER",
    "DECOMPRESSION_ERROR",
    "DEPTH_LIMIT",
    "DRIVE_PATH",
    "DUPLICATE_PATH",
    "EMPTY_PATH",
    "EMPTY_PATH_SEGMENT",
    "ENTRY_LIMIT",
    "ENTRY_SIZE_LIMIT",
    "EOF_GARBAGE",
    "ERROR_CODES",
    "EXTRACTION_COLLISION",
    "EXTRACTION_FAILED",
    "EXTRACTION_OVERWRITE",
    "EXTRACTION_REFUSED",
    "EXTRACTION_SYMLINK",
    "FILE_DIRECTORY_COLLISION",
    "HARDLINK",
    "INVALID_ENCODING",
    "INVALID_INPUT",
    "INVALID_OPTIONS",
    "LINK_CYCLE",
    "LINK_ESCAPE",
    "MALFORMED_TAR",
    "METADATA_LIMIT",
    "MODE_BITS",
    "PAX_CONFLICT",
    "PAX_MALFORMED",
    "PATH_LENGTH_LIMIT",
    "PATH_TRAVERSAL",
    "RATIO_LIMIT",
    "RESERVED_NAME",
    "SOURCE_CHANGED",
    "SPECIAL_FILE",
    "SYMLINK",
    "TarCageError",
    "TarExtractionError",
    "TarFormatError",
    "TarInputError",
    "TarLinkError",
    "TarOptionError",
    "TarPathError",
    "TarResourceError",
    "TRAILING_DOT_OR_SPACE",
    "TRUNCATED",
    "UNC_PATH",
    "UNCOMPRESSED_LIMIT",
    "UNSUPPORTED_FORMAT",
    "UNSUPPORTED_TYPEFLAG",
    "error_class_for_code",
    "raise_typed",
]

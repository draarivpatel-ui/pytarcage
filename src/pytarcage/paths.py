"""Strict POSIX path validation and lexical in-root link resolution."""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable, Optional, Tuple

from .errors import (
    ABSOLUTE_PATH,
    BACKSLASH_PATH,
    COMPONENT_LENGTH_LIMIT,
    CONTROL_CHARACTER,
    DEPTH_LIMIT,
    DRIVE_PATH,
    EMPTY_PATH,
    EMPTY_PATH_SEGMENT,
    INVALID_ENCODING,
    LINK_ESCAPE,
    PATH_LENGTH_LIMIT,
    PATH_TRAVERSAL,
    RESERVED_NAME,
    TRAILING_DOT_OR_SPACE,
    UNC_PATH,
    raise_typed,
)
from .models import TarPolicy

_WINDOWS_RESERVED = frozenset(
    [
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "COM¹",
        "COM²",
        "COM³",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "LPT¹",
        "LPT²",
        "LPT³",
    ]
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_EXTRA_INVISIBLE = frozenset(["\u115f", "\u1160", "\u2800", "\u3164", "\uffa0"])


def _is_surrogate(char: str) -> bool:
    value = ord(char)
    return 0xD800 <= value <= 0xDFFF


def _is_dangerous_character(char: str) -> bool:
    if _is_surrogate(char):
        return True
    category = unicodedata.category(char)
    if category in ("Cc", "Cf", "Cs"):
        return True
    if char in ("\u2028", "\u2029"):
        return True
    return char in _EXTRA_INVISIBLE


def _first_dangerous_character(value: str) -> Optional[str]:
    for char in value:
        if _is_dangerous_character(char):
            return char
    return None


def _validate_text_characters(value: str, entry_name: Optional[str]) -> None:
    char = _first_dangerous_character(value)
    if char is not None:
        if _is_surrogate(char):
            raise_typed(INVALID_ENCODING, "path contains an unpaired Unicode surrogate", entry_name)
        raise_typed(
            CONTROL_CHARACTER,
            "path contains a control, format, newline-like, or invisible character U+%04X" % ord(char),
            entry_name,
        )


def _validate_component(component: str, policy: TarPolicy, entry_name: Optional[str]) -> None:
    encoded_length = len(component.encode("utf-8"))
    if encoded_length > policy.max_component_length:
        raise_typed(COMPONENT_LENGTH_LIMIT, "path component exceeds max_component_length", entry_name)
    if component.endswith(".") or component.endswith(" "):
        raise_typed(TRAILING_DOT_OR_SPACE, "path component ends with a dot or space", entry_name)
    base = component.split(".", 1)[0].rstrip(". ").upper()
    if base in _WINDOWS_RESERVED:
        raise_typed(RESERVED_NAME, "path component uses a reserved Windows device name", entry_name)


def _validate_common_path_text(path: str, policy: TarPolicy, entry_name: Optional[str]) -> None:
    if not isinstance(path, str):
        raise_typed(INVALID_ENCODING, "path must be text", entry_name)
    if path == "":
        raise_typed(EMPTY_PATH, "path is empty", entry_name)
    _validate_text_characters(path, entry_name)
    if "\\" in path:
        raise_typed(BACKSLASH_PATH, "path contains a backslash separator", entry_name)
    if len(path.encode("utf-8")) > policy.max_path_length:
        raise_typed(PATH_LENGTH_LIMIT, "path exceeds max_path_length", entry_name)
    if path.startswith("//"):
        raise_typed(UNC_PATH, "path is a UNC-style absolute path", entry_name)
    if path.startswith("/"):
        raise_typed(ABSOLUTE_PATH, "path is absolute", entry_name)
    if _DRIVE_RE.match(path):
        raise_typed(DRIVE_PATH, "path uses a Windows drive letter", entry_name)
    if ":" in path:
        raise_typed(DRIVE_PATH, "path contains a colon reserved for Windows drives or alternate streams", entry_name)


def validate_archive_path(path: str, policy: TarPolicy, entry_name: Optional[str] = None) -> Tuple[str, Tuple[str, ...]]:
    """Validate a member path and return its normalized form and segments.

    The accepted form is a relative POSIX path with no dot segments, empty
    segments, separators forbidden on Windows, device names, control or format
    characters, or ambiguity at filesystems with case-insensitive behavior.
    """

    if entry_name is None and isinstance(path, str):
        entry_name = path
    _validate_common_path_text(path, policy, entry_name)
    if path.endswith("//"):
        raise_typed(EMPTY_PATH_SEGMENT, "path contains repeated trailing separators", entry_name)
    stripped = path[:-1] if path.endswith("/") else path
    if stripped == "":
        raise_typed(EMPTY_PATH, "path has no file name after directory separators", entry_name)
    segments = stripped.split("/")
    if len(segments) > policy.max_depth:
        raise_typed(DEPTH_LIMIT, "path exceeds max_depth", entry_name)
    for segment in segments:
        if segment == "":
            raise_typed(EMPTY_PATH_SEGMENT, "path contains an empty segment", entry_name)
        if segment in (".", ".."):
            raise_typed(PATH_TRAVERSAL, "path contains a dot traversal segment", entry_name)
        if _DRIVE_RE.match(segment):
            raise_typed(DRIVE_PATH, "path segment uses a Windows drive prefix", entry_name)
        _validate_component(segment, policy, entry_name)
    normalized = "/".join(segments)
    return normalized, tuple(segments)


def _validate_link_text(target: str, policy: TarPolicy, entry_name: Optional[str]) -> None:
    if not isinstance(target, str):
        raise_typed(INVALID_ENCODING, "link target must be text", entry_name)
    if target == "":
        raise_typed(EMPTY_PATH, "link target is empty", entry_name)
    _validate_text_characters(target, entry_name)
    if "\\" in target:
        raise_typed(BACKSLASH_PATH, "link target contains a backslash separator", entry_name)
    if len(target.encode("utf-8")) > policy.max_path_length:
        raise_typed(PATH_LENGTH_LIMIT, "link target exceeds max_path_length", entry_name)
    if target.startswith("//"):
        raise_typed(UNC_PATH, "link target is a UNC-style absolute path", entry_name)
    if target.startswith("/"):
        raise_typed(ABSOLUTE_PATH, "link target is absolute", entry_name)
    if _DRIVE_RE.match(target):
        raise_typed(DRIVE_PATH, "link target uses a Windows drive letter", entry_name)
    if ":" in target:
        raise_typed(DRIVE_PATH, "link target contains a colon reserved for Windows drives or alternate streams", entry_name)


def _resolve_dot_segments(base: Tuple[str, ...], target: str, policy: TarPolicy, entry_name: Optional[str]) -> Tuple[str, ...]:
    output = list(base)
    pieces = target.split("/")
    for piece in pieces:
        if piece == "":
            raise_typed(EMPTY_PATH_SEGMENT, "link target contains an empty segment", entry_name)
        if piece == ".":
            continue
        if piece == "..":
            if not output:
                raise_typed(LINK_ESCAPE, "link target resolves outside the archive root", entry_name)
            output.pop()
            continue
        if _DRIVE_RE.match(piece):
            raise_typed(DRIVE_PATH, "link target segment uses a Windows drive prefix", entry_name)
        _validate_component(piece, policy, entry_name)
        output.append(piece)
        if len(output) > policy.max_depth:
            raise_typed(DEPTH_LIMIT, "resolved link target exceeds max_depth", entry_name)
    if not output:
        raise_typed(LINK_ESCAPE, "link target resolves to the archive root itself", entry_name)
    return tuple(output)


def resolve_symlink_target(
    target: str,
    parent_segments: Tuple[str, ...],
    policy: TarPolicy,
    entry_name: Optional[str] = None,
) -> Tuple[str, ...]:
    """Resolve a symlink target lexically relative to its parent directory.

    Dot segments are permitted only while the resolved path remains inside the
    archive root. The result is the canonical in-archive target location.
    """

    _validate_link_text(target, policy, entry_name)
    return _resolve_dot_segments(parent_segments, target, policy, entry_name)


def resolve_hardlink_target(
    target: str,
    policy: TarPolicy,
    entry_name: Optional[str] = None,
) -> Tuple[str, ...]:
    """Resolve a hardlink target as an archive-root-relative path."""

    _validate_link_text(target, policy, entry_name)
    return _resolve_dot_segments(tuple(), target, policy, entry_name)


def collision_key(segments: Iterable[str]) -> str:
    """Return the Unicode and case-insensitive collision key for segments."""

    text = "/".join(segments)
    return unicodedata.normalize("NFKC", text).casefold()


def relative_target(parent_segments: Tuple[str, ...], target_segments: Tuple[str, ...]) -> str:
    """Construct a relative POSIX symlink target after path stripping."""

    common = 0
    limit = min(len(parent_segments), len(target_segments))
    while common < limit and parent_segments[common] == target_segments[common]:
        common += 1
    pieces = [".."] * (len(parent_segments) - common)
    pieces.extend(target_segments[common:])
    if not pieces:
        return "."
    return "/".join(pieces)


__all__ = [
    "collision_key",
    "relative_target",
    "resolve_hardlink_target",
    "resolve_symlink_target",
    "validate_archive_path",
]

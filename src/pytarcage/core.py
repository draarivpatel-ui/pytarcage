"""Public inspection, parsing, and path-validation API."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .errors import (
    COMPRESSED_LIMIT,
    DUPLICATE_PATH,
    FILE_DIRECTORY_COLLISION,
    HARDLINK,
    INVALID_OPTIONS,
    LINK_CYCLE,
    RATIO_LIMIT,
    TarCageError,
    TarOptionError,
    error_class_for_code,
)
from .models import Finding, TarEntry, TarPolicy, TarReport, TarStats
from .parser import TarStreamParser
from .paths import collision_key, validate_archive_path
from .streams import make_source_factory, open_bounded_reader

_OPTION_ALIASES = {
    "max_bytes": "max_uncompressed_bytes",
    "max_ratio": "max_compression_ratio",
}


def resolve_policy(policy: Optional[TarPolicy] = None, options: Optional[Dict[str, object]] = None) -> TarPolicy:
    """Resolve a policy and validated keyword overrides."""

    if policy is None:
        resolved = TarPolicy()
    elif isinstance(policy, TarPolicy):
        resolved = policy
    else:
        raise TarOptionError(INVALID_OPTIONS, "policy must be a TarPolicy instance", repr(policy))
    if not options:
        return resolved
    updates: Dict[str, object] = {}
    valid = set(TarPolicy._fields)
    for key, value in options.items():
        key = _OPTION_ALIASES.get(key, key)
        if key not in valid:
            raise TarOptionError(INVALID_OPTIONS, "unknown policy option " + repr(key), repr(value))
        updates[key] = value
    try:
        return resolved._replace(**updates)
    except TypeError as exc:
        raise TarOptionError(INVALID_OPTIONS, "invalid policy override: " + str(exc))


def _finding_from_error(exc: TarCageError) -> Finding:
    return Finding(exc.code, exc.message, "error", None, exc.entry_name)


def _path_text(segments: Tuple[str, ...]) -> str:
    return "/".join(segments)


def _cross_validate_entries(entries: Tuple[TarEntry, ...], policy: TarPolicy) -> Tuple[Finding, ...]:
    findings: List[Finding] = []
    by_path: Dict[str, TarEntry] = {}
    collision_seen: Dict[str, TarEntry] = {}

    for entry in entries:
        exact_key = entry.normalized_name
        previous = by_path.get(exact_key)
        if previous is not None:
            if previous.kind != entry.kind:
                findings.append(
                    Finding(
                        FILE_DIRECTORY_COLLISION,
                        "members with different types occupy the same path",
                        "error",
                        entry.index,
                        entry.name,
                    )
                )
            elif policy.reject_duplicates:
                findings.append(
                    Finding(DUPLICATE_PATH, "duplicate member path", "error", entry.index, entry.name)
                )
        else:
            by_path[exact_key] = entry

        key = collision_key(entry.path_segments)
        other = collision_seen.get(key)
        if other is not None and other.normalized_name != entry.normalized_name and policy.case_insensitive_duplicates:
            findings.append(
                Finding(
                    DUPLICATE_PATH,
                    "member path collides under Unicode normalization or case folding",
                    "error",
                    entry.index,
                    entry.name,
                )
            )
        elif other is None:
            collision_seen[key] = entry

    for entry in entries:
        for length in range(1, len(entry.path_segments)):
            ancestor_text = _path_text(entry.path_segments[:length])
            ancestor = by_path.get(ancestor_text)
            if ancestor is not None and ancestor.kind != "directory":
                findings.append(
                    Finding(
                        FILE_DIRECTORY_COLLISION,
                        "a non-directory member is used as a path ancestor",
                        "error",
                        entry.index,
                        entry.name,
                    )
                )
                break

    hardlink_graph: Dict[str, str] = {}
    for entry in entries:
        if entry.kind != "hardlink":
            continue
        target_text = _path_text(entry.link_segments)
        target = by_path.get(target_text)
        if target is None:
            findings.append(
                Finding(HARDLINK, "hardlink target is not present in the archive", "error", entry.index, entry.name)
            )
            continue
        if target.kind not in ("file", "hardlink"):
            findings.append(
                Finding(HARDLINK, "hardlink target is not a regular file or hardlink", "error", entry.index, entry.name)
            )
            continue
        if target.kind == "hardlink":
            hardlink_graph[entry.normalized_name] = target_text

    for start in hardlink_graph:
        seen = set()
        current = start
        while current in hardlink_graph:
            if current in seen:
                findings.append(
                    Finding(LINK_CYCLE, "hardlink targets form a cycle", "error", None, start)
                )
                break
            seen.add(current)
            current = hardlink_graph[current]

    symlink_by_path = {entry.normalized_name: entry for entry in entries if entry.kind == "symlink"}

    def first_symlink_prefix(segments: Tuple[str, ...]) -> Optional[TarEntry]:
        for length in range(1, len(segments) + 1):
            target = symlink_by_path.get(_path_text(segments[:length]))
            if target is not None:
                return target
        return None

    def symlink_cycle(start_entry: TarEntry) -> bool:
        seen = set()
        current = start_entry
        while True:
            target = first_symlink_prefix(current.link_segments)
            if target is None:
                return False
            if target.normalized_name in seen or target.normalized_name == start_entry.normalized_name:
                return True
            seen.add(current.normalized_name)
            current = target

    for entry in entries:
        if entry.kind == "symlink" and symlink_cycle(entry):
            findings.append(Finding(LINK_CYCLE, "symlink targets form a cycle", "error", entry.index, entry.name))

    return tuple(findings)


def _build_stats(reader: object, parser: Optional[TarStreamParser], entries: Tuple[TarEntry, ...]) -> TarStats:
    compressed = getattr(reader, "compressed_bytes", 0) if reader is not None else 0
    uncompressed = getattr(reader, "uncompressed_bytes", 0) if reader is not None else 0
    if parser is None:
        return TarStats(
            entries=len(entries),
            files=0,
            directories=0,
            symlinks=0,
            hardlinks=0,
            special_files=0,
            compressed_bytes=compressed,
            uncompressed_bytes=uncompressed,
            entry_bytes=0,
            metadata_bytes=0,
            compression_ratio=1.0,
            maximum_entry_size=0,
            source_sha256=getattr(reader, "digest", "") if reader is not None else "",
        )
    compression = getattr(reader, "compression", "none") if reader is not None else "none"
    if compression == "none" or compressed == 0:
        ratio = 1.0
    else:
        ratio = float(uncompressed) / float(compressed)
    return TarStats(
        entries=len(entries),
        files=parser.files,
        directories=parser.directories,
        symlinks=parser.symlinks,
        hardlinks=parser.hardlinks,
        special_files=parser.special_files,
        compressed_bytes=compressed,
        uncompressed_bytes=uncompressed,
        entry_bytes=parser.entry_bytes,
        metadata_bytes=parser.metadata_bytes,
        compression_ratio=ratio,
        maximum_entry_size=parser.maximum_entry_size,
        source_sha256=getattr(reader, "digest", "") if reader is not None else "",
    )


def _source_rejection_report(exc: TarCageError) -> TarReport:
    stats = TarStats(
        entries=0,
        files=0,
        directories=0,
        symlinks=0,
        hardlinks=0,
        special_files=0,
        compressed_bytes=0,
        uncompressed_bytes=0,
        entry_bytes=0,
        metadata_bytes=0,
        compression_ratio=1.0,
        maximum_entry_size=0,
        source_sha256="",
    )
    return TarReport(
        safe=False,
        format="unknown",
        compression="unknown",
        entries=tuple(),
        findings=(Finding(exc.code, exc.message, "error", None, exc.entry_name),),
        stats=stats,
    )


def _inspect_factory(factory: object, policy: TarPolicy) -> TarReport:
    entries: List[TarEntry] = []
    findings: List[Finding] = []
    reader = None
    parser: Optional[TarStreamParser] = None
    try:
        reader = open_bounded_reader(factory, policy)
        parser = TarStreamParser(reader, policy)
        while True:
            entry = parser.next_entry()
            if entry is None:
                break
            entries.append(entry)
        findings.extend(_cross_validate_entries(tuple(entries), policy))
        stats = _build_stats(reader, parser, tuple(entries))
        if reader.compression != "none" and stats.compression_ratio > policy.max_compression_ratio:
            findings.append(Finding(RATIO_LIMIT, "final compression ratio exceeds max_compression_ratio"))
    except TarCageError as exc:
        if exc.code == "PYTARCAGE_INVALID_INPUT":
            raise
        findings.append(_finding_from_error(exc))
        stats = _build_stats(reader, parser, tuple(entries))
    finally:
        if reader is not None:
            reader.close()

    archive_format = parser.format if parser is not None else "unknown"
    compression = getattr(reader, "compression", "unknown") if reader is not None else "unknown"
    return TarReport(
        safe=not findings,
        format=archive_format,
        compression=compression,
        entries=tuple(entries),
        findings=tuple(findings),
        stats=stats,
    )


def inspect_tar(source: object, *, policy: Optional[TarPolicy] = None, **options: object) -> TarReport:
    """Inspect a tar archive without extracting any member.

    The result is safe only when structural parsing, decompression bounds,
    path validation, link validation, metadata validation, EOF hygiene, and
    cross-entry collision checks all pass.
    """

    resolved = resolve_policy(policy, options)
    try:
        factory = make_source_factory(source, resolved)
    except TarCageError as exc:
        if exc.code == COMPRESSED_LIMIT:
            return _source_rejection_report(exc)
        raise
    return _inspect_factory(factory, resolved)


def audit_tar(source: object, *, policy: Optional[TarPolicy] = None, **options: object) -> TarReport:
    """Alias for :func:`inspect_tar` intended for audit-oriented callers."""

    return inspect_tar(source, policy=policy, **options)


def _report_error(report: TarReport) -> TarCageError:
    if report.findings:
        first = report.findings[0]
        return error_class_for_code(first.code)(first.code, first.message, first.entry_name, report.findings)
    return TarCageError("PYTARCAGE_MALFORMED_TAR", "archive is unsafe", None, report.findings)


def parse_tar(source: object, *, policy: Optional[TarPolicy] = None, **options: object) -> Tuple[TarEntry, ...]:
    """Strictly parse an archive and return entries, raising if unsafe."""

    report = inspect_tar(source, policy=policy, **options)
    if not report.safe:
        raise _report_error(report)
    return report.entries


def list_tar_entries(source: object, *, policy: Optional[TarPolicy] = None, **options: object) -> Tuple[str, ...]:
    """Return normalized member names from a strictly safe archive."""

    return tuple(entry.name for entry in parse_tar(source, policy=policy, **options))


def validate_tar_path(path: str, *, policy: Optional[TarPolicy] = None, **options: object) -> str:
    """Validate one archive member path and return its normalized form."""

    resolved = resolve_policy(policy, options)
    normalized, _segments = validate_archive_path(path, resolved, path)
    return normalized


__all__ = [
    "audit_tar",
    "inspect_tar",
    "list_tar_entries",
    "parse_tar",
    "resolve_policy",
    "validate_tar_path",
]

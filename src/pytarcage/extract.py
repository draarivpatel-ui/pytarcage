"""Filesystem-confined safe extraction for pre-verified tar archives."""

from __future__ import annotations

import itertools
import os
import secrets
import stat
import threading
from typing import Dict, List, Optional, Tuple

from .core import _inspect_factory, resolve_policy
from .errors import (
    EXTRACTION_COLLISION,
    EXTRACTION_FAILED,
    EXTRACTION_OVERWRITE,
    EXTRACTION_REFUSED,
    EXTRACTION_SYMLINK,
    INVALID_INPUT,
    INVALID_OPTIONS,
    SOURCE_CHANGED,
    TarExtractionError,
    TarInputError,
)
from .models import ExtractedFile, ExtractionReport, TarEntry, TarPolicy, TarReport
from .parser import TarStreamParser
from .paths import collision_key, relative_target, validate_archive_path
from .streams import make_source_factory, open_bounded_reader, read_path_snapshot

_TEMP_COUNTER = itertools.count(1)
_TEMP_COUNTER_LOCK = threading.Lock()


class _PlannedEntry:
    __slots__ = ("entry", "segments", "name", "link_segments", "link_target")

    def __init__(
        self,
        entry: TarEntry,
        segments: Tuple[str, ...],
        link_segments: Tuple[str, ...] = tuple(),
        link_target: str = "",
    ) -> None:
        self.entry = entry
        self.segments = segments
        self.name = "/".join(segments)
        self.link_segments = link_segments
        self.link_target = link_target


def _extraction_failure(code: str, reason: str, target: object) -> TarExtractionError:
    if isinstance(target, (str, bytes, os.PathLike)):
        name = os.fspath(target)
        if isinstance(name, bytes):
            name = repr(name)
    else:
        name = repr(target)
    return TarExtractionError(code, reason, name)


def _inside_root(root: str, path: str) -> bool:
    try:
        return os.path.commonpath((root, path)) == root
    except ValueError:
        return False


def _lstat_or_none(path: str) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "could not inspect destination filesystem object", path)


def _ensure_directory_path(root: str, segments: Tuple[str, ...], created: set) -> int:
    current = root
    created_count = 0
    for segment in segments:
        current = os.path.join(current, segment)
        if not _inside_root(root, current):
            raise _extraction_failure(EXTRACTION_REFUSED, "refusing to write outside the extraction target", current)
        info = _lstat_or_none(current)
        if info is None:
            try:
                os.mkdir(current, 0o755)
                os.chmod(current, 0o755)
                created.add(current)
                created_count += 1
                info = os.lstat(current)
            except FileExistsError:
                info = _lstat_or_none(current)
            except OSError:
                raise _extraction_failure(EXTRACTION_FAILED, "could not create destination directory", current)
        if info is None:
            raise _extraction_failure(EXTRACTION_FAILED, "destination directory disappeared during extraction", current)
        if stat.S_ISLNK(info.st_mode):
            raise _extraction_failure(
                EXTRACTION_SYMLINK,
                "refusing to traverse a symlink inside the extraction target",
                current,
            )
        if not stat.S_ISDIR(info.st_mode):
            raise _extraction_failure(
                EXTRACTION_COLLISION,
                "a non-directory blocks a required extraction directory",
                current,
            )
        resolved = os.path.realpath(current)
        if not _inside_root(root, resolved):
            raise _extraction_failure(EXTRACTION_REFUSED, "directory resolves outside the extraction target", current)
    return created_count


def _temporary_sibling(parent: str) -> str:
    with _TEMP_COUNTER_LOCK:
        counter = next(_TEMP_COUNTER)
    return os.path.join(parent, ".pytarcage-{}-{}-{}".format(os.getpid(), counter, secrets.token_hex(8)))


def _open_temporary_sibling(parent: str) -> Tuple[str, int]:
    for _attempt in range(5):
        temporary = _temporary_sibling(parent)
        try:
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            return temporary, descriptor
        except FileExistsError:
            continue
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "could not create a temporary extraction file", parent)
    raise _extraction_failure(EXTRACTION_FAILED, "could not create a unique temporary extraction file", parent)


def _write_all(descriptor: int, data: bytes, target: str) -> None:
    offset = 0
    while offset < len(data):
        try:
            written = os.write(descriptor, data[offset:])
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "file write failed", target)
        if written == 0:
            raise _extraction_failure(EXTRACTION_FAILED, "file write made no progress", target)
        offset += written


def _check_file_destination(destination: str, overwrite: bool) -> None:
    existing = _lstat_or_none(destination)
    if existing is None:
        return
    if stat.S_ISLNK(existing.st_mode):
        raise _extraction_failure(
            EXTRACTION_SYMLINK,
            "refusing to overwrite a symlink inside the extraction target",
            destination,
        )
    if stat.S_ISDIR(existing.st_mode):
        raise _extraction_failure(
            EXTRACTION_COLLISION,
            "a directory already occupies a file extraction path",
            destination,
        )
    if not overwrite:
        raise _extraction_failure(EXTRACTION_OVERWRITE, "destination exists and overwrite is false", destination)
    if not stat.S_ISREG(existing.st_mode):
        raise _extraction_failure(
            EXTRACTION_COLLISION,
            "a special filesystem object occupies a file extraction path",
            destination,
        )


def _install_temporary_file(temporary: str, destination: str, overwrite: bool) -> None:
    if overwrite:
        try:
            os.replace(temporary, destination)
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "atomic extraction rename failed", destination)
        return
    try:
        os.link(temporary, destination)
    except FileExistsError:
        raise _extraction_failure(
            EXTRACTION_OVERWRITE,
            "destination appeared during extraction and overwrite is false",
            destination,
        )
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "atomic extraction link failed", destination)
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "temporary extraction file could not be unlinked", temporary)


def _hardened_mode(mode: int, directory: bool, policy: TarPolicy) -> int:
    if not policy.preserve_permissions:
        return 0o755 if directory else 0o644
    mask = 0o7777 if policy.allow_special_mode_bits else 0o777
    result = mode & mask
    result &= ~0o022
    result |= 0o700 if directory else 0o600
    return result


def _prepare_destination(dest_dir: object) -> str:
    if not isinstance(dest_dir, (str, os.PathLike)):
        raise TarInputError(INVALID_INPUT, "destination must be a filesystem path")
    try:
        path = os.fspath(dest_dir)
    except Exception as exc:
        raise TarInputError(INVALID_INPUT, "destination path conversion failed with " + exc.__class__.__name__)
    if not isinstance(path, str) or path == "":
        raise TarInputError(INVALID_INPUT, "destination path must be non-empty text")
    try:
        info = os.lstat(path)
    except ValueError:
        raise TarInputError(INVALID_INPUT, "destination path is not valid for the filesystem")
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "destination directory does not exist or cannot be inspected", path)
    if stat.S_ISLNK(info.st_mode):
        raise _extraction_failure(EXTRACTION_SYMLINK, "destination directory itself is a symlink", path)
    if not stat.S_ISDIR(info.st_mode):
        raise _extraction_failure(EXTRACTION_COLLISION, "destination exists but is not a directory", path)
    root = os.path.realpath(path)
    if not os.path.isdir(root):
        raise _extraction_failure(EXTRACTION_FAILED, "destination directory cannot be resolved", path)
    return root


def _prepare_entries(
    entries: Tuple[TarEntry, ...],
    strip_components: int,
    policy: TarPolicy,
) -> Tuple[Dict[int, _PlannedEntry], Tuple[str, ...]]:
    planned: Dict[int, _PlannedEntry] = {}
    planned_by_name: Dict[str, _PlannedEntry] = {}
    collision_seen: Dict[str, str] = {}
    skipped: List[str] = []
    for entry in entries:
        if len(entry.path_segments) <= strip_components:
            skipped.append(entry.name)
            continue
        segments = tuple(entry.path_segments[strip_components:])
        normalized = "/".join(segments)
        validate_archive_path(normalized, policy, entry.name)
        if normalized in planned_by_name:
            raise TarExtractionError(
                EXTRACTION_COLLISION,
                "strip_components makes two archive members occupy one destination path",
                entry.name,
            )
        folded = collision_key(segments)
        previous = collision_seen.get(folded)
        if previous is not None and previous != normalized and policy.case_insensitive_duplicates:
            raise TarExtractionError(
                EXTRACTION_COLLISION,
                "strip_components makes two archive members collide under Unicode normalization or case folding",
                entry.name,
            )
        if previous is None:
            collision_seen[folded] = normalized

        link_segments: Tuple[str, ...] = tuple()
        link_target = ""
        if entry.kind in ("symlink", "hardlink"):
            if len(entry.link_segments) <= strip_components:
                raise TarExtractionError(
                    EXTRACTION_REFUSED,
                    "link target is removed by strip_components",
                    entry.name,
                )
            link_segments = tuple(entry.link_segments[strip_components:])
            if entry.kind == "hardlink":
                link_target = "/".join(link_segments)
            else:
                link_target = relative_target(tuple(segments[:-1]), link_segments)
                if link_target == ".":
                    raise TarExtractionError(EXTRACTION_REFUSED, "symlink resolves to the extraction root", entry.name)
        plan = _PlannedEntry(entry, segments, link_segments, link_target)
        planned[entry.index] = plan
        planned_by_name[normalized] = plan

    for plan in planned.values():
        for length in range(1, len(plan.segments)):
            ancestor_text = "/".join(plan.segments[:length])
            ancestor = planned_by_name.get(ancestor_text)
            if ancestor is not None and ancestor.entry.kind != "directory":
                raise TarExtractionError(
                    EXTRACTION_COLLISION,
                    "strip_components makes a non-directory member into a path ancestor",
                    plan.entry.name,
                )
    return planned, tuple(skipped)


def _write_regular_file(
    parser: TarStreamParser,
    plan: _PlannedEntry,
    root: str,
    policy: TarPolicy,
    created_directories: set,
) -> Tuple[str, int, int]:
    segments = plan.segments
    if not segments:
        raise _extraction_failure(EXTRACTION_REFUSED, "file entry has no safe extraction path", plan.entry.name)
    parent_segments = tuple(segments[:-1])
    created_count = _ensure_directory_path(root, parent_segments, created_directories)
    parent = os.path.join(root, *parent_segments) if parent_segments else root
    destination = os.path.join(parent, segments[-1])
    if not _inside_root(root, destination):
        raise _extraction_failure(EXTRACTION_REFUSED, "refusing to write outside the extraction target", destination)
    _check_file_destination(destination, policy.overwrite)

    temporary: Optional[str] = None
    descriptor: Optional[int] = None
    try:
        temporary, descriptor = _open_temporary_sibling(parent)
        remaining = plan.entry.size
        while remaining:
            chunk = parser.read_data(min(64 * 1024, remaining))
            if not chunk:
                raise _extraction_failure(EXTRACTION_FAILED, "archive ended inside a regular file", plan.entry.name)
            _write_all(descriptor, chunk, destination)
            remaining -= len(chunk)
        try:
            os.fsync(descriptor)
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "file sync failed", destination)
        try:
            os.fchmod(descriptor, _hardened_mode(plan.entry.mode, False, policy))
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "file permission hardening failed", destination)
        os.close(descriptor)
        descriptor = None
        _check_file_destination(destination, policy.overwrite)
        resolved_parent = os.path.realpath(parent)
        if not _inside_root(root, resolved_parent):
            raise _extraction_failure(EXTRACTION_REFUSED, "parent directory resolves outside the extraction target", parent)
        _install_temporary_file(temporary, destination, policy.overwrite)
    except Exception:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise
    return destination, plan.entry.size, created_count


def _create_directory(
    plan: _PlannedEntry,
    root: str,
    created_directories: set,
) -> Tuple[str, int]:
    count = _ensure_directory_path(root, plan.segments, created_directories)
    path = os.path.join(root, *plan.segments) if plan.segments else root
    return path, count


def _check_new_link_destination(destination: str) -> None:
    existing = _lstat_or_none(destination)
    if existing is not None:
        raise _extraction_failure(EXTRACTION_COLLISION, "link destination already exists", destination)


def _order_hardlinks(links_pending: List[_PlannedEntry]) -> List[_PlannedEntry]:
    hardlinks = [plan for plan in links_pending if plan.entry.kind == "hardlink"]
    hardlink_names = {plan.name for plan in hardlinks}
    dependents: Dict[str, List[_PlannedEntry]] = {}
    dependency_counts: Dict[str, int] = {}
    ready: List[_PlannedEntry] = []
    for plan in hardlinks:
        depends_on_hardlink = plan.link_target in hardlink_names
        dependency_counts[plan.name] = 1 if depends_on_hardlink else 0
        if depends_on_hardlink:
            dependents.setdefault(plan.link_target, []).append(plan)
        else:
            ready.append(plan)

    ordered: List[_PlannedEntry] = []
    ready_index = 0
    while ready_index < len(ready):
        plan = ready[ready_index]
        ready_index += 1
        ordered.append(plan)
        for dependent in dependents.get(plan.name, []):
            dependency_counts[dependent.name] -= 1
            if dependency_counts[dependent.name] == 0:
                ready.append(dependent)

    if len(ordered) != len(hardlinks):
        raise TarExtractionError(
            EXTRACTION_COLLISION,
            "hardlink dependency order could not be resolved after pre-flight inspection",
            hardlinks[0].entry.name if hardlinks else None,
        )
    return ordered


def _create_hardlink(plan: _PlannedEntry, root: str, created_directories: set) -> str:
    parent_segments = tuple(plan.segments[:-1])
    _ensure_directory_path(root, parent_segments, created_directories)
    parent = os.path.join(root, *parent_segments) if parent_segments else root
    destination = os.path.join(parent, plan.segments[-1])
    source = os.path.join(root, *plan.link_segments) if plan.link_segments else root
    if not _inside_root(root, destination) or not _inside_root(root, source):
        raise _extraction_failure(EXTRACTION_REFUSED, "hardlink escapes the extraction target", plan.entry.name)
    _check_new_link_destination(destination)
    info = _lstat_or_none(source)
    if info is None or not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise _extraction_failure(EXTRACTION_COLLISION, "hardlink source is not an extracted regular file", source)
    if not _inside_root(root, os.path.realpath(source)):
        raise _extraction_failure(EXTRACTION_REFUSED, "hardlink source resolves outside the extraction target", source)
    try:
        os.link(source, destination)
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "hardlink creation failed", destination)
    return destination


def _create_symlink(plan: _PlannedEntry, root: str, created_directories: set) -> str:
    parent_segments = tuple(plan.segments[:-1])
    _ensure_directory_path(root, parent_segments, created_directories)
    parent = os.path.join(root, *parent_segments) if parent_segments else root
    destination = os.path.join(parent, plan.segments[-1])
    if not _inside_root(root, destination):
        raise _extraction_failure(EXTRACTION_REFUSED, "symlink escapes the extraction target", plan.entry.name)
    _check_new_link_destination(destination)
    resolved = os.path.realpath(destination)
    if not _inside_root(root, resolved):
        raise _extraction_failure(EXTRACTION_REFUSED, "symlink target resolves outside the extraction target", destination)
    try:
        os.symlink(plan.link_target, destination)
    except OSError:
        raise _extraction_failure(EXTRACTION_FAILED, "symlink creation failed", destination)
    info = _lstat_or_none(destination)
    if info is None or not stat.S_ISLNK(info.st_mode):
        raise _extraction_failure(EXTRACTION_FAILED, "created symlink cannot be verified", destination)
    resolved_after = os.path.realpath(destination)
    if not _inside_root(root, resolved_after):
        try:
            os.unlink(destination)
        except OSError:
            pass
        raise _extraction_failure(EXTRACTION_REFUSED, "created symlink resolves outside the extraction target", destination)
    return destination


def _apply_directory_modes(plans: List[_PlannedEntry], root: str, policy: TarPolicy) -> None:
    ordered = sorted((p for p in plans if p.entry.kind == "directory"), key=lambda p: len(p.segments), reverse=True)
    for plan in ordered:
        path = os.path.join(root, *plan.segments)
        info = _lstat_or_none(path)
        if info is None or not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise _extraction_failure(EXTRACTION_COLLISION, "extracted directory cannot be verified", path)
        try:
            os.chmod(path, _hardened_mode(plan.entry.mode, True, policy))
        except OSError:
            raise _extraction_failure(EXTRACTION_FAILED, "directory permission hardening failed", path)


def _dry_run_report(
    root: str,
    planned: Dict[int, _PlannedEntry],
    skipped: Tuple[str, ...],
    report: TarReport,
) -> ExtractionReport:
    files: List[ExtractedFile] = []
    directories: List[str] = []
    links: List[str] = []
    byte_total = 0
    for index in sorted(planned):
        plan = planned[index]
        destination = os.path.join(root, *plan.segments)
        if plan.entry.kind == "file":
            files.append(ExtractedFile(plan.name, destination, plan.entry.size))
            byte_total += plan.entry.size
        elif plan.entry.kind == "directory":
            directories.append(plan.name)
        elif plan.entry.kind in ("symlink", "hardlink"):
            links.append(plan.name)
    count = len(files) + len(directories) + len(links)
    return ExtractionReport(
        target_dir=root,
        dry_run=True,
        entries_written=count,
        files_written=len(files),
        directories_created=len(directories),
        links_created=len(links),
        bytes_written=byte_total,
        files=tuple(files),
        directories=tuple(directories),
        links=tuple(links),
        skipped=skipped,
        report=report,
    )


def extract_tar(
    source: object,
    dest_dir: object,
    *,
    policy: Optional[TarPolicy] = None,
    strip_components: int = 0,
    dry_run: bool = False,
    **options: object,
) -> ExtractionReport:
    """Extract only after a complete safe pre-flight inspection.

    Path input is snapshotted once under the compressed-byte cap before the
    pre-flight pass. Extraction then parses the same immutable bytes twice and
    compares the compressed source digest as defense in depth.
    """

    if isinstance(strip_components, bool) or not isinstance(strip_components, int) or strip_components < 0:
        raise TarExtractionError(INVALID_OPTIONS, "strip_components must be a non-negative integer")
    if not isinstance(dry_run, bool):
        raise TarExtractionError(INVALID_OPTIONS, "dry_run must be a boolean")
    resolved = resolve_policy(policy, options)
    if isinstance(source, (str, os.PathLike)):
        source = read_path_snapshot(source, resolved)
    root = _prepare_destination(dest_dir)
    factory = make_source_factory(source, resolved)
    report = _inspect_factory(factory, resolved)
    if not report.safe:
        first = report.findings[0] if report.findings else None
        message = first.message if first is not None else "archive failed pre-flight inspection"
        name = first.entry_name if first is not None else None
        raise TarExtractionError(EXTRACTION_REFUSED, "pre-flight inspection refused extraction: " + message, name, report.findings)

    planned, skipped = _prepare_entries(report.entries, strip_components, resolved)
    if dry_run:
        return _dry_run_report(root, planned, skipped, report)

    files: List[ExtractedFile] = []
    directories: List[str] = []
    links_pending: List[_PlannedEntry] = []
    directory_plans: List[_PlannedEntry] = []
    created_directories = set()
    byte_total = 0
    second_digest = ""

    reader = open_bounded_reader(factory, resolved)
    try:
        parser = TarStreamParser(reader, resolved)
        while True:
            entry = parser.next_entry()
            if entry is None:
                break
            plan = planned.get(entry.index)
            if plan is None:
                continue
            if entry.kind == "file":
                destination, byte_count, _created = _write_regular_file(parser, plan, root, resolved, created_directories)
                files.append(ExtractedFile(plan.name, destination, byte_count))
                byte_total += byte_count
            elif entry.kind == "directory":
                path, _count = _create_directory(plan, root, created_directories)
                directories.append(plan.name)
                directory_plans.append(plan)
            elif entry.kind in ("symlink", "hardlink"):
                links_pending.append(plan)
            else:
                raise TarExtractionError(
                    EXTRACTION_REFUSED,
                    "extraction never writes special or unknown tar member types",
                    entry.name,
                )
        second_digest = reader.digest
    finally:
        reader.close()

    if second_digest != report.stats.source_sha256:
        raise TarExtractionError(SOURCE_CHANGED, "source changed between inspection and extraction")

    hardlink_count = 0
    symlink_count = 0
    for plan in _order_hardlinks(links_pending):
        _create_hardlink(plan, root, created_directories)
        hardlink_count += 1
    for plan in links_pending:
        if plan.entry.kind == "symlink":
            _create_symlink(plan, root, created_directories)
            symlink_count += 1
    _apply_directory_modes(directory_plans, root, resolved)

    links_created = hardlink_count + symlink_count
    entries_written = len(files) + len(directory_plans) + links_created
    return ExtractionReport(
        target_dir=root,
        dry_run=False,
        entries_written=entries_written,
        files_written=len(files),
        directories_created=len(created_directories),
        links_created=links_created,
        bytes_written=byte_total,
        files=tuple(files),
        directories=tuple(directories),
        links=tuple(plan.name for plan in links_pending),
        skipped=skipped,
        report=report,
    )


__all__ = ["extract_tar"]

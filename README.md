# pytarcage

pytarcage is a zero-dependency Python library for tar archive security inspection and conservative filesystem extraction. It targets Python 3.9 through 3.13 and uses only the standard library at runtime.

The package independently parses raw tar headers, POSIX ustar metadata, PAX extended headers, GNU long-name and long-link blocks, and old-style V7-compatible headers. It does not delegate untrusted archive structure or path safety decisions to `tarfile`.

## Security posture

- CWE-22 tar-slip defenses reject absolute POSIX paths, Windows drive paths, UNC-style paths, dot traversal segments, empty segments, backslash separators, NUL and control characters, bidirectional or invisible format characters, unpaired Unicode surrogates, Windows reserved device names, trailing dots or spaces, overlong components, overlong paths, and excessive depth.
- CWE-59 and CWE-61 link defenses block symlinks and hardlinks by default. Explicitly permitted symlinks are lexically confined inside the archive root, link cycles are rejected, hardlinks must target regular archive files, and extraction never follows pre-existing symlinks in the destination tree.
- Character devices, block devices, FIFOs, contiguous files, sparse PAX entries, and unknown typeflags are blocked by default. Extraction never writes special files even when structural inspection is relaxed.
- Setuid, setgid, and sticky mode bits are rejected by default during inspection. Extraction hardens permissions to `0o644` for files and `0o755` for directories unless permission preservation is explicitly enabled, in which case modes are clamped and group or other write bits are removed.
- Header checksums are verified independently. PAX records use strict length, newline, key, duplicate, UTF-8, NUL, and control-byte validation. Conflicting path, linkpath, or size metadata is rejected. GNU long-name and long-link blocks must be uniquely and exactly terminated.
- EOF hygiene requires two zero blocks. With the default strict EOF policy, non-zero trailing bytes after those blocks are rejected as appended garbage or polyglot material.
- CWE-409 resource defenses enforce compressed input bytes, decompressed tar stream bytes, per-entry bytes, entry count, compression ratio, metadata bytes, path depth, and path length. Duplicate and case-insensitive colliding paths are rejected by default.
- Gzip uses a streaming `zlib` decompressor. Bzip2 and xz use streaming standard-library decompressors. Every decompression call has a bounded output length, so bomb output is aborted incrementally instead of being allocated in one attacker-sized object.
- Extraction performs a complete pre-flight pass, then re-parses the same source and compares the SHA-256 digest of the compressed input stream before completing. A changed source fails closed.
- File writes use random exclusive temporary siblings and atomic same-directory installation. Parent components are checked with `lstat` and realpath boundary verification. Existing files are not overwritten by default.

## Supported scope

Supported input is a raw `.tar` stream or a tar stream compressed as gzip, bzip2, or xz. Compression is detected by magic bytes, not by file extension. Concatenated compressed streams and trailing compressed garbage are rejected.

Supported member types for extraction are regular files and directories. Symlinks and hardlinks can be enabled explicitly and are extracted only after strict confinement checks. Devices, FIFOs, sockets, sparse files, contiguous files, unknown types, encrypted or compressed member payloads, and format extensions outside the documented parser scope are never extracted.

The API accepts bytes-like objects, filesystem paths, and binary streams. Inspection streams path sources. Extraction first reads one immutable snapshot of a path source, capped by `max_compressed_bytes`, so a swapped or mutated archive cannot race the verification and write passes. Non-seekable streams are buffered only up to `max_compressed_bytes`; the cap is checked before copying bytes-like input.

Tar does not store a per-member CRC. Inspection therefore validates structure, metadata, bounds, paths, links, and EOF hygiene. Extraction verifies exact member byte counts while streaming the second pass.

## Installation

```bash
python3 -m pip install pytarcage
```

## Inspection

```python
from pytarcage import inspect_tar

report = inspect_tar("archive.tar.gz")
if not report.safe:
    for finding in report.findings:
        print(finding.code, finding.entry_name, finding.message)
```

The report has this stable shape:

```python
report.safe
report.format        # ustar, gnu, pax, or v7
report.compression   # none, gzip, bzip2, or xz
report.entries
report.findings
report.stats
```

`audit_tar` is an alias with the same behavior. `parse_tar` returns entries only when the complete report is safe. `list_tar_entries` returns normalized member names. `validate_tar_path` validates one member path and returns its normalized form.

Branch on `TarCageError.code`, not the human-readable message. The complete stable list is exported as `ERROR_CODES`.

## Extraction

```python
from pytarcage import extract_tar

result = extract_tar("archive.tar.gz", "private-empty-directory")
```

The destination must be an existing directory and must not itself be a symlink. A dry run performs the complete pre-flight validation without writing:

```python
result = extract_tar("archive.tar.gz", "private-empty-directory", dry_run=True)
```

Path components can be stripped using the tar convention:

```python
result = extract_tar("archive.tar.gz", "out", strip_components=1)
```

Links whose target is removed by stripping are refused. Existing regular files are replaced only with an explicit policy override:

```python
from pytarcage import TarPolicy, extract_tar

policy = TarPolicy(overwrite=True)
result = extract_tar("archive.tar", "out", policy=policy)
```

Symlinks and hardlinks remain blocked unless explicitly enabled:

```python
policy = TarPolicy(allow_symlinks=True, allow_hardlinks=True)
```

Even then, members are never written through symlinks. Links are created after regular files, their resolved locations must remain inside the extraction root, cycles are rejected, and existing destination objects are not replaced.

## Policy

`TarPolicy` is immutable and validated at construction time:

```python
from pytarcage import TarPolicy

policy = TarPolicy(
    max_compressed_bytes=64 * 1024 * 1024,
    max_uncompressed_bytes=128 * 1024 * 1024,
    max_entry_bytes=32 * 1024 * 1024,
    max_entries=1000,
    max_depth=20,
    max_path_length=512,
    max_component_length=255,
    max_compression_ratio=100.0,
    max_metadata_bytes=1024 * 1024,
)
```

Every public API also accepts validated keyword overrides:

```python
from pytarcage import inspect_tar

report = inspect_tar(
    "archive.tar.xz",
    max_entries=500,
    max_compression_ratio=20.0,
)
```

## Command line

```bash
pytarcage inspect archive.tar.gz
pytarcage audit archive.tar.xz --json
pytarcage extract archive.tar.gz private-empty-directory --dry-run
pytarcage extract archive.tar out --max-entries 500 --max-ratio 20
```

Exit codes are:

- `0`: inspection is safe, or extraction completed successfully
- `1`: the archive is unsafe or extraction was refused
- `2`: command line usage or caller input is invalid

CLI error output neutralizes terminal control, newline, bidirectional, and invisible Unicode characters.

## Examples

Runnable examples are in `examples/`:

```bash
PYTHONPATH=src python3 examples/inspect_file.py archive.tar.gz
PYTHONPATH=src python3 examples/safe_extract.py archive.tar.gz private-empty-directory
```

## Error handling

```python
from pytarcage import TarCageError, extract_tar

try:
    extract_tar("archive.tar.gz", "out")
except TarCageError as exc:
    if exc.code == "PYTARCAGE_PATH_TRAVERSAL":
        reject_archive()
    else:
        quarantine_archive()
```

The typed exception hierarchy is `TarCageError` with `TarInputError`, `TarOptionError`, `TarFormatError`, `TarPathError`, `TarLinkError`, `TarResourceError`, and `TarExtractionError` subclasses.

## Test evidence and development

The offline unittest suite contains 1102 real tests covering ustar, PAX, GNU metadata, V7 headers, gzip, bzip2 and xz streaming bounds, tar-slip variants, symlink and hardlink escapes, special files, mode hardening, Unicode and Windows path attacks, real temporary-directory extraction, CLI behavior, distribution packaging, and repository hygiene. All 1102 tests passed in the local verification run for this commit.

Run the suite with:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

The project has no runtime dependencies and no third-party test dependencies.

## License

MIT. See `LICENSE`.

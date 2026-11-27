# Changelog

## 1.0.0

Initial release.

- Independent bounded parser for raw tar, POSIX ustar, PAX, GNU long metadata, and V7-compatible headers
- Streaming gzip, bzip2, and xz decompression with byte and compression-ratio caps
- Tar-slip, Unicode, Windows path, symlink, hardlink, special-file, metadata-conflict, EOF, and resource-exhaustion defenses
- Pre-flight verified safe extraction with immutable source snapshots, atomic file installation, and destination symlink refusal
- Structured inspection reports, immutable policy objects, typed exceptions, stable error codes, and a command line interface

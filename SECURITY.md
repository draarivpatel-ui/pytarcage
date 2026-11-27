# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a vulnerability

Do not open a public issue for an exploitable vulnerability. Use the GitHub private vulnerability reporting flow for `draarivpatel-ui/pytarcage` when the repository is public.

Include:

- the pytarcage version
- the Python version and operating system
- a minimal archive generator or hex fixture
- the security impact and whether extraction is required
- whether a proof of concept writes outside the extraction root, escapes resource limits, or only causes a safe rejection

Do not include real secrets, personal data, or large malicious archives. A small generator script is preferred.

## Scope

In scope:

- writes outside the extraction root
- symlink or hardlink escape during extraction
- bypass of compressed, decompressed, entry-count, metadata, or compression-ratio limits
- parser differentials that cause extraction bytes or paths to differ from inspected bytes or paths
- silent acceptance of malformed checksums, conflicting PAX metadata, or unknown typeflags

Out of scope:

- archives rejected with a documented error but no security impact
- denial of service caused by input or output sizes the caller explicitly configured
- a hostile local process racing filesystem operations inside a destination directory it already controls
- vulnerabilities in third-party software, since pytarcage has no runtime dependencies

## Hardening expectations

pytarcage is fail closed by default. Relaxing `allow_symlinks`, `allow_hardlinks`, `allow_special_files`, `allow_special_mode_bits`, `strict_eof`, or byte limits is an explicit caller decision and reduces the default protection level.

# Contributing

Contributions are welcome. Please keep the security model conservative and the runtime dependency-free.

## Development setup

No third-party runtime or test dependency is required. Use Python 3.9 or newer.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Rules for changes

- Keep the public error codes stable. Add a new code rather than repurposing an old one.
- Prefer fail-closed behavior for ambiguous or conflicting archive metadata.
- Do not use `tarfile` to make safety decisions for untrusted input.
- Do not add runtime dependencies.
- Add regression tests for every parser, path, link, decompression, extraction, or CLI change.
- Test on Python 3.9 syntax. Do not use newer syntax even if tests run on a newer interpreter.
- Do not include secrets, personal data, local absolute paths, or large generated fixtures in the repository.

## Pull requests

A useful pull request includes:

1. the threat model or correctness problem
2. a minimal reproducer
3. the regression test
4. the fix
5. the exact local test command and result

Small focused pull requests are easier to review than broad rewrites.

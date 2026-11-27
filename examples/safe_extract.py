"""Extract an archive into an existing private directory after inspection."""

from __future__ import annotations

import sys

from pytarcage import TarCageError, extract_tar


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: safe_extract.py ARCHIVE EXISTING_DESTINATION", file=sys.stderr)
        return 2
    try:
        result = extract_tar(sys.argv[1], sys.argv[2])
    except TarCageError as exc:
        print(exc.code + ": " + exc.message, file=sys.stderr)
        return 1
    print("wrote " + str(result.files_written) + " files and " + str(result.bytes_written) + " bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

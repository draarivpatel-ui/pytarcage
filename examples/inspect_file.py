"""Inspect one archive path and print machine readable findings."""

from __future__ import annotations

import json
import sys

from pytarcage import inspect_tar


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: inspect_file.py ARCHIVE", file=sys.stderr)
        return 2
    report = inspect_tar(sys.argv[1])
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if report.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())

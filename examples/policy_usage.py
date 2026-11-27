"""Show immutable policy use for inspection."""

from __future__ import annotations

import sys

from pytarcage import TarPolicy, inspect_tar


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: policy_usage.py ARCHIVE", file=sys.stderr)
        return 2
    policy = TarPolicy(max_entries=100, max_compression_ratio=20.0)
    report = inspect_tar(sys.argv[1], policy=policy)
    print("safe=" + str(report.safe))
    print("entries=" + str(report.stats.entries))
    print("compression=" + report.compression)
    return 0 if report.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Command line interface for pytarcage."""

from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from typing import Optional, Sequence

from .core import audit_tar, inspect_tar
from .errors import INVALID_INPUT, INVALID_OPTIONS, TarCageError
from .extract import extract_tar
from .models import TarPolicy


def neutralize_text(value: object) -> str:
    """Neutralize terminal control, newline, and bidirectional characters."""

    text = str(value)
    output = []
    for char in text:
        code = ord(char)
        category = unicodedata.category(char)
        if category == "Cc" or code == 127 or category in ("Cf", "Cs") or char in ("\u2028", "\u2029"):
            output.append("\\u%04X" % code)
        else:
            output.append(char)
    return "".join(output)


class NeutralizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that cannot write hostile control text to a terminal."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(2, neutralize_text(self.prog) + ": error: " + neutralize_text(message) + "\n")


def _positive_int(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if value < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def _nonnegative_int(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer")
    if value < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return value


def _ratio(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number")
    if value < 1.0:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = NeutralizingArgumentParser(
        prog="pytarcage",
        description="Inspect and safely extract tar archives with fail-closed security limits.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("archive", help="tar, tar.gz, tgz, tar.bz2, or tar.xz archive path")
        sub.add_argument("--json", action="store_true", help="print the complete structured JSON report")
        sub.add_argument("--max-bytes", type=_positive_int, default=None, help="maximum decompressed tar stream bytes")
        sub.add_argument("--max-compressed-bytes", type=_positive_int, default=None, help="maximum input bytes")
        sub.add_argument("--max-entry-bytes", type=_positive_int, default=None, help="maximum bytes in one member")
        sub.add_argument("--max-entries", type=_positive_int, default=None, help="maximum member count")
        sub.add_argument("--max-ratio", type=_ratio, default=None, help="maximum compression ratio")
        sub.add_argument("--max-depth", type=_positive_int, default=None, help="maximum path depth")
        sub.add_argument("--max-path-length", type=_positive_int, default=None, help="maximum path bytes")
        sub.add_argument("--max-metadata-bytes", type=_positive_int, default=None, help="maximum PAX/GNU metadata bytes")
        sub.add_argument("--allow-symlinks", action="store_true", help="permit confined symlinks")
        sub.add_argument("--allow-hardlinks", action="store_true", help="permit confined hardlinks")
        sub.add_argument("--allow-special-files", action="store_true", help="permit structural inspection of special files")
        sub.add_argument("--allow-special-mode-bits", action="store_true", help="permit setuid, setgid, and sticky bits in headers")
        sub.add_argument("--no-strict-eof", action="store_true", help="do not reject non-zero bytes after tar EOF blocks")

    inspect_parser = subparsers.add_parser("inspect", help="inspect an archive")
    add_common(inspect_parser)
    audit_parser = subparsers.add_parser("audit", help="audit an archive using the same engine as inspect")
    add_common(audit_parser)

    extract_parser = subparsers.add_parser("extract", help="extract an archive after pre-flight verification")
    add_common(extract_parser)
    extract_parser.add_argument("dest_dir", help="existing private destination directory")
    extract_parser.add_argument("--strip-components", type=_nonnegative_int, default=0, help="strip leading path components")
    extract_parser.add_argument("--dry-run", action="store_true", help="verify and report without writing")
    extract_parser.add_argument("--overwrite", action="store_true", help="replace existing regular files only")
    extract_parser.add_argument("--preserve-permissions", action="store_true", help="preserve clamped archive permission bits")
    return parser


def _policy_options(args: argparse.Namespace) -> dict:
    options = {
        "allow_symlinks": bool(args.allow_symlinks),
        "allow_hardlinks": bool(args.allow_hardlinks),
        "allow_special_files": bool(args.allow_special_files),
        "allow_special_mode_bits": bool(args.allow_special_mode_bits),
        "strict_eof": not bool(args.no_strict_eof),
    }
    mapping = {
        "max_bytes": "max_uncompressed_bytes",
        "max_compressed_bytes": "max_compressed_bytes",
        "max_entry_bytes": "max_entry_bytes",
        "max_entries": "max_entries",
        "max_ratio": "max_compression_ratio",
        "max_depth": "max_depth",
        "max_path_length": "max_path_length",
        "max_metadata_bytes": "max_metadata_bytes",
    }
    for arg_name, policy_name in mapping.items():
        value = getattr(args, arg_name)
        if value is not None:
            options[policy_name] = value
    return options


def _print_inspection_human(report: object) -> None:
    print("safe: " + ("yes" if report.safe else "no"))  # type: ignore[attr-defined]
    print("format: " + neutralize_text(report.format))  # type: ignore[attr-defined]
    print("compression: " + neutralize_text(report.compression))  # type: ignore[attr-defined]
    print("entries: " + str(report.stats.entries))  # type: ignore[attr-defined]
    print("findings: " + str(len(report.findings)))  # type: ignore[attr-defined]
    for finding in report.findings:  # type: ignore[attr-defined]
        name = finding.entry_name if finding.entry_name is not None else "-"
        print(
            neutralize_text(finding.code)
            + " "
            + neutralize_text(name)
            + " "
            + neutralize_text(finding.message)
        )


def _print_extraction_human(report: object) -> None:
    print("dry_run: " + ("yes" if report.dry_run else "no"))  # type: ignore[attr-defined]
    print("entries_written: " + str(report.entries_written))  # type: ignore[attr-defined]
    print("files_written: " + str(report.files_written))  # type: ignore[attr-defined]
    print("directories_created: " + str(report.directories_created))  # type: ignore[attr-defined]
    print("links_created: " + str(report.links_created))  # type: ignore[attr-defined]
    print("bytes_written: " + str(report.bytes_written))  # type: ignore[attr-defined]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    options = _policy_options(args)
    try:
        if args.command in ("inspect", "audit"):
            if args.command == "inspect":
                report = inspect_tar(args.archive, **options)
            else:
                report = audit_tar(args.archive, **options)
            if args.json:
                print(json.dumps(report.to_dict(), sort_keys=True, separators=(",", ":")))
            else:
                _print_inspection_human(report)
            return 0 if report.safe else 1

        if args.command == "extract":
            extract_options = dict(options)
            if args.overwrite:
                extract_options["overwrite"] = True
            if args.preserve_permissions:
                extract_options["preserve_permissions"] = True
            result = extract_tar(
                args.archive,
                args.dest_dir,
                strip_components=args.strip_components,
                dry_run=args.dry_run,
                **extract_options,
            )
            if args.json:
                print(json.dumps(result.to_dict(), sort_keys=True, separators=(",", ":")))
            else:
                _print_extraction_human(result)
            return 0
    except TarCageError as exc:
        print(
            "error: "
            + neutralize_text(exc.code)
            + ": "
            + neutralize_text(exc.message),
            file=sys.stderr,
        )
        if exc.code in (INVALID_INPUT, INVALID_OPTIONS):
            return 2
        return 1
    except OSError as exc:
        print("error: PYTARCAGE_INVALID_INPUT: " + neutralize_text(exc.__class__.__name__), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

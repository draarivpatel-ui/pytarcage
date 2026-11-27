"""Command line interface behavior and output-neutralization tests."""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pytarcage.cli import neutralize_text

from _support import TarCageTestCase, make_entry, make_tar, simple_file_tar


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


def run_cli(args):
    env = dict(os.environ)
    env["PYTHONPATH"] = SRC + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "pytarcage"] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=ROOT,
        timeout=10,
    )


class CliCase(TarCageTestCase):
    def write_archive(self, data: bytes, suffix=".tar") -> str:
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        self.addCleanup(lambda: os.path.exists(handle.name) and os.unlink(handle.name))
        handle.write(data)
        handle.close()
        return handle.name


class TestInspectCli(CliCase):
    pass


def _add_inspect_cli_tests() -> None:
    def inspect_human_safe(self):
        path = self.write_archive(simple_file_tar("x", b"x"))
        result = run_cli(["inspect", path])
        self.assertEqual(0, result.returncode, result.stderr.decode("utf-8", "replace"))
        output = result.stdout.decode()
        self.assertIn("safe: yes", output)
        self.assertIn("format: ustar", output)
        self.assertIn("compression: none", output)
    TestInspectCli.test_inspect_human_safe = inspect_human_safe

    def inspect_json_safe(self):
        path = self.write_archive(simple_file_tar("x", b"x"))
        result = run_cli(["inspect", path, "--json"])
        self.assertEqual(0, result.returncode)
        report = json.loads(result.stdout.decode())
        self.assertTrue(report["safe"])
        self.assertEqual("ustar", report["format"])
        self.assertEqual("none", report["compression"])
        self.assertIn("entries", report)
        self.assertIn("findings", report)
        self.assertIn("stats", report)
    TestInspectCli.test_inspect_json_safe = inspect_json_safe

    def audit_json_safe(self):
        path = self.write_archive(simple_file_tar("x", b"x"))
        result = run_cli(["audit", path, "--json"])
        self.assertEqual(0, result.returncode)
        self.assertTrue(json.loads(result.stdout.decode())["safe"])
    TestInspectCli.test_audit_json_safe = audit_json_safe

    def unsafe_archive_exit_one(self):
        path = self.write_archive(simple_file_tar("../evil", b"x"))
        result = run_cli(["inspect", path])
        self.assertEqual(1, result.returncode)
        self.assertIn("safe: no", result.stdout.decode())
    TestInspectCli.test_unsafe_archive_exit_one = unsafe_archive_exit_one

    def unsafe_json_exit_one(self):
        path = self.write_archive(simple_file_tar("../evil", b"x"))
        result = run_cli(["inspect", path, "--json"])
        self.assertEqual(1, result.returncode)
        report = json.loads(result.stdout.decode())
        self.assertFalse(report["safe"])
        self.assertEqual("PYTARCAGE_PATH_TRAVERSAL", report["findings"][0]["code"])
    TestInspectCli.test_unsafe_json_exit_one = unsafe_json_exit_one

    def gzip_compression_reported(self):
        path = self.write_archive(gzip.compress(simple_file_tar("x", b"x"), mtime=0), ".tgz")
        result = run_cli(["inspect", path, "--json"])
        self.assertEqual(0, result.returncode)
        self.assertEqual("gzip", json.loads(result.stdout.decode())["compression"])
    TestInspectCli.test_gzip_compression_reported = gzip_compression_reported

    def missing_archive_exit_two(self):
        result = run_cli(["inspect", "not-a-real-archive-file"])
        self.assertEqual(2, result.returncode)
        self.assertIn("PYTARCAGE_INVALID_INPUT", result.stderr.decode())
    TestInspectCli.test_missing_archive_exit_two = missing_archive_exit_two

    def usage_error_exit_two(self):
        result = run_cli(["inspect"])
        self.assertEqual(2, result.returncode)
    TestInspectCli.test_usage_error_exit_two = usage_error_exit_two

    def unknown_command_exit_two(self):
        result = run_cli(["wat"])
        self.assertEqual(2, result.returncode)
    TestInspectCli.test_unknown_command_exit_two = unknown_command_exit_two


_add_inspect_cli_tests()


class TestCliOptions(CliCase):
    pass


def _add_option_tests() -> None:
    def max_entries_option(self):
        archive = make_tar([make_entry("a", b"x"), make_entry("b", b"x")])
        path = self.write_archive(archive)
        result = run_cli(["inspect", path, "--max-entries", "1", "--json"])
        self.assertEqual(1, result.returncode)
        report = json.loads(result.stdout.decode())
        self.assertEqual("PYTARCAGE_ENTRY_LIMIT", report["findings"][0]["code"])
    TestCliOptions.test_max_entries_option = max_entries_option

    def max_bytes_option(self):
        path = self.write_archive(simple_file_tar("x", b"x" * 100))
        result = run_cli(["inspect", path, "--max-bytes", "100", "--json"])
        self.assertEqual(1, result.returncode)
    TestCliOptions.test_max_bytes_option = max_bytes_option

    def max_compressed_bytes_option(self):
        path = self.write_archive(simple_file_tar("x", b"x" * 100))
        result = run_cli(["inspect", path, "--max-compressed-bytes", "100", "--json"])
        self.assertEqual(1, result.returncode)
    TestCliOptions.test_max_compressed_bytes_option = max_compressed_bytes_option

    def max_ratio_option(self):
        path = self.write_archive(gzip.compress(simple_file_tar("x", b"x" * 1000), mtime=0))
        result = run_cli(["inspect", path, "--max-ratio", "1.1", "--json"])
        self.assertEqual(1, result.returncode)
    TestCliOptions.test_max_ratio_option = max_ratio_option

    def invalid_ratio_usage(self):
        path = self.write_archive(simple_file_tar("x", b"x"))
        result = run_cli(["inspect", path, "--max-ratio", "0.5"])
        self.assertEqual(2, result.returncode)
    TestCliOptions.test_invalid_ratio_usage = invalid_ratio_usage

    def invalid_max_entries_usage(self):
        path = self.write_archive(simple_file_tar("x", b"x"))
        result = run_cli(["inspect", path, "--max-entries", "0"])
        self.assertEqual(2, result.returncode)
    TestCliOptions.test_invalid_max_entries_usage = invalid_max_entries_usage

    def symlink_default_exit_one(self):
        archive = make_tar([
            make_entry("target", b"x"),
            make_entry("link", b"", typeflag="2", linkname="target"),
        ])
        path = self.write_archive(archive)
        result = run_cli(["inspect", path])
        self.assertEqual(1, result.returncode)
    TestCliOptions.test_symlink_default_exit_one = symlink_default_exit_one

    def symlink_allowed_exit_zero(self):
        archive = make_tar([
            make_entry("target", b"x"),
            make_entry("link", b"", typeflag="2", linkname="target"),
        ])
        path = self.write_archive(archive)
        result = run_cli(["inspect", path, "--allow-symlinks"])
        self.assertEqual(0, result.returncode)
    TestCliOptions.test_symlink_allowed_exit_zero = symlink_allowed_exit_zero

    def strict_eof_default_exit_one(self):
        path = self.write_archive(simple_file_tar("x", b"x") + b"garbage")
        result = run_cli(["inspect", path])
        self.assertEqual(1, result.returncode)
    TestCliOptions.test_strict_eof_default_exit_one = strict_eof_default_exit_one

    def no_strict_eof_exit_zero(self):
        path = self.write_archive(simple_file_tar("x", b"x") + b"garbage")
        result = run_cli(["inspect", path, "--no-strict-eof"])
        self.assertEqual(0, result.returncode)
    TestCliOptions.test_no_strict_eof_exit_zero = no_strict_eof_exit_zero


_add_option_tests()


class TestExtractCli(CliCase):
    pass


def _add_extract_cli_tests() -> None:
    def extract_real(self):
        archive_path = self.write_archive(simple_file_tar("x", b"content"))
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root])
            self.assertEqual(0, result.returncode, result.stderr.decode())
            with open(os.path.join(root, "x"), "rb") as handle:
                self.assertEqual(b"content", handle.read())
    TestExtractCli.test_extract_real = extract_real

    def extract_json(self):
        archive_path = self.write_archive(simple_file_tar("x", b"content"))
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root, "--json"])
            self.assertEqual(0, result.returncode)
            report = json.loads(result.stdout.decode())
            self.assertEqual(1, report["files_written"])
            self.assertFalse(report["dry_run"])
    TestExtractCli.test_extract_json = extract_json

    def extract_dry_run(self):
        archive_path = self.write_archive(simple_file_tar("x", b"content"))
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root, "--dry-run", "--json"])
            self.assertEqual(0, result.returncode)
            self.assertTrue(json.loads(result.stdout.decode())["dry_run"])
            self.assertEqual([], os.listdir(root))
    TestExtractCli.test_extract_dry_run = extract_dry_run

    def extract_unsafe_exit_one(self):
        archive_path = self.write_archive(simple_file_tar("../evil", b"x"))
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root])
            self.assertEqual(1, result.returncode)
            self.assertIn("PYTARCAGE_EXTRACTION_REFUSED", result.stderr.decode())
    TestExtractCli.test_extract_unsafe_exit_one = extract_unsafe_exit_one

    def extract_strip_components(self):
        archive = make_tar([make_entry("root/x", b"x")])
        archive_path = self.write_archive(archive)
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root, "--strip-components", "1"])
            self.assertEqual(0, result.returncode)
            self.assertTrue(os.path.isfile(os.path.join(root, "x")))
    TestExtractCli.test_extract_strip_components = extract_strip_components

    def extract_invalid_strip_usage(self):
        archive_path = self.write_archive(simple_file_tar("x", b"x"))
        with tempfile.TemporaryDirectory() as root:
            result = run_cli(["extract", archive_path, root, "--strip-components", "-1"])
            self.assertEqual(2, result.returncode)
    TestExtractCli.test_extract_invalid_strip_usage = extract_invalid_strip_usage


_add_extract_cli_tests()


class TestCliOutputNeutralization(CliCase):
    pass


def _add_neutralization_tests() -> None:
    payloads = ["bad\x1b[31mname", "bad\nname", "bad\u202ename", "bad\x07name", "bad\x9bname"]
    for index, payload in enumerate(payloads):
        def test(self, payload=payload):
            archive_path = self.write_archive(simple_file_tar(payload, b"x"))
            result = run_cli(["inspect", archive_path])
            self.assertEqual(1, result.returncode)
            output = result.stdout.decode("utf-8", "replace") + result.stderr.decode("utf-8", "replace")
            self.assertNotIn("\x1b[31m", output)
            self.assertNotIn("\u202e", output)
            self.assertNotIn("\x9b", output)
        setattr(TestCliOutputNeutralization, "test_neutralized_output_%02d" % index, test)

    def test_c1_control_is_escaped(self):
        self.assertEqual("\\u009B", neutralize_text("\x9b"))
    TestCliOutputNeutralization.test_c1_control_is_escaped = test_c1_control_is_escaped

    def test_argparse_unrecognized_argument_is_neutralized(self):
        hostile = "--wat\n\x1b[31m\u202e\x9b"
        result = run_cli(["inspect", "missing-archive", hostile])
        self.assertEqual(2, result.returncode)
        output = result.stderr.decode("utf-8", "replace")
        self.assertNotIn(hostile, output)
        self.assertNotIn("\x1b[31m", output)
        self.assertNotIn("\u202e", output)
        self.assertNotIn("\x9b", output)
        self.assertIn("\\u009B", output)
    TestCliOutputNeutralization.test_argparse_unrecognized_argument_is_neutralized = test_argparse_unrecognized_argument_is_neutralized


_add_neutralization_tests()


if __name__ == "__main__":
    unittest.main()

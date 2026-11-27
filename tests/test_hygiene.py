"""Repository, packaging, API, and hygiene checks."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest
import unittest.loader

import pytarcage

from _support import TarCageTestCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def repo_files():
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout:
            return [
                os.path.join(ROOT, item)
                for item in result.stdout.decode("utf-8", "surrogateescape").split("\x00")
                if item
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    output = []
    excluded_dirs = {".git", "__pycache__", "build", "dist", ".venv", "venv"}
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [item for item in dirs if item not in excluded_dirs and not item.endswith(".egg-info")]
        for name in files:
            if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                continue
            output.append(os.path.join(base, name))
    return output


def read_repo(path):
    with open(path, "rb") as handle:
        return handle.read()


def assert_python_compiles(testcase, path):
    source = read_repo(path)
    try:
        compile(source, path, "exec")
    except SyntaxError as exc:
        testcase.fail("Python syntax error in {}: {}".format(path, exc))


class TestRepositoryHygiene(TarCageTestCase):
    def test_required_top_level_files_exist(self):
        required = [
            "pyproject.toml",
            "LICENSE",
            "README.md",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            "CHANGELOG.md",
            "MANIFEST.in",
            ".gitignore",
            ".gitattributes",
        ]
        for name in required:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)

    def test_required_source_files_exist(self):
        required = [
            "__init__.py",
            "__main__.py",
            "cli.py",
            "core.py",
            "errors.py",
            "extract.py",
            "models.py",
            "parser.py",
            "paths.py",
            "streams.py",
            "py.typed",
        ]
        for name in required:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "src", "pytarcage", name)), name)

    def test_required_workflows_exist(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, ".github", "workflows", "ci.yml")))
        self.assertTrue(os.path.isfile(os.path.join(ROOT, ".github", "workflows", "publish.yml")))

    def test_examples_exist(self):
        for name in ["inspect_file.py", "safe_extract.py", "policy_usage.py"]:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "examples", name)), name)

    def test_pyproject_is_zero_dependency(self):
        text = read_repo(os.path.join(ROOT, "pyproject.toml")).decode()
        self.assertIn('dependencies = []', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('pytarcage = "pytarcage.cli:main"', text)

    def test_license_identity(self):
        text = read_repo(os.path.join(ROOT, "LICENSE")).decode()
        self.assertIn("Copyright (c) 2026 draarivpatel-ui", text)

    def test_ci_matrix(self):
        text = read_repo(os.path.join(ROOT, ".github", "workflows", "ci.yml")).decode()
        self.assertIn("ubuntu-24.04", text)
        for version in ["3.9", "3.10", "3.11", "3.12", "3.13"]:
            self.assertIn(version, text)

    def test_publish_oidc_hardening(self):
        text = read_repo(os.path.join(ROOT, ".github", "workflows", "publish.yml")).decode()
        self.assertIn("id-token: write", text)
        self.assertIn("environment: pypi", text)
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", text)
        self.assertNotIn("password:", text)

    def test_no_em_or_en_dashes_in_tracked_files(self):
        forbidden = [b"\xe2\x80\x94", b"\xe2\x80\x93"]
        offenders = []
        for path in repo_files():
            data = read_repo(path)
            if any(item in data for item in forbidden):
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual([], offenders)

    def test_no_local_user_paths_in_tracked_files(self):
        needle = "/" + "Users" + "/"
        offenders = []
        for path in repo_files():
            data = read_repo(path)
            if needle.encode() in data:
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual([], offenders)

    def test_no_coauthored_by_in_tracked_files(self):
        offenders = []
        for path in repo_files():
            if ("Co" + "-Authored" + "-By").encode() in read_repo(path):
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual([], offenders)

    def test_no_common_private_email_in_tracked_files(self):
        offenders = []
        needles = [("gmail" + ".com").encode(), ("proton" + ".me").encode(), ("outlook" + ".com").encode()]
        for path in repo_files():
            data = read_repo(path).lower()
            if any(needle in data for needle in needles):
                offenders.append(os.path.relpath(path, ROOT))
        self.assertEqual([], offenders)

    def test_source_compiles(self):
        source_dir = os.path.join(ROOT, "src", "pytarcage")
        for name in os.listdir(source_dir):
            if name.endswith(".py"):
                assert_python_compiles(self, os.path.join(source_dir, name))

    def test_examples_compile(self):
        examples_dir = os.path.join(ROOT, "examples")
        for name in os.listdir(examples_dir):
            if name.endswith(".py"):
                assert_python_compiles(self, os.path.join(examples_dir, name))

    def test_tests_compile(self):
        tests_dir = os.path.join(ROOT, "tests")
        for name in os.listdir(tests_dir):
            if name.endswith(".py"):
                assert_python_compiles(self, os.path.join(tests_dir, name))

    def test_src_does_not_delegate_untrusted_parsing_to_tarfile(self):
        source_dir = os.path.join(ROOT, "src", "pytarcage")
        offenders = []
        for name in os.listdir(source_dir):
            if name.endswith(".py"):
                data = read_repo(os.path.join(source_dir, name))
                if b"tarfile" in data:
                    offenders.append(name)
        self.assertEqual([], offenders)

    def test_public_api_exports(self):
        for name in [
            "inspect_tar",
            "audit_tar",
            "parse_tar",
            "list_tar_entries",
            "extract_tar",
            "validate_tar_path",
            "TarPolicy",
            "TarCageError",
            "ERROR_CODES",
        ]:
            self.assertTrue(hasattr(pytarcage, name), name)

    def test_error_codes_unique_and_prefixed(self):
        codes = pytarcage.ERROR_CODES
        self.assertEqual(len(codes), len(set(codes)))
        self.assertTrue(all(code.startswith("PYTARCAGE_") for code in codes))

    def test_version_consistency(self):
        self.assertEqual("1.0.0", pytarcage.__version__)
        self.assertIn("## 1.0.0", read_repo(os.path.join(ROOT, "CHANGELOG.md")).decode())

    def test_readme_documents_api_and_cli(self):
        text = read_repo(os.path.join(ROOT, "README.md")).decode()
        for needle in ["inspect_tar", "audit_tar", "parse_tar", "list_tar_entries", "extract_tar", "validate_tar_path", "pytarcage inspect", "pytarcage extract"]:
            self.assertIn(needle, text)

    def test_check_dist_script_exists(self):
        path = os.path.join(ROOT, "scripts", "check_dist.py")
        self.assertTrue(os.path.isfile(path))
        text = read_repo(path).decode()
        self.assertIn("pytarcage/py.typed", text)
        self.assertIn("tests are present in the wheel", text)

    def test_unittest_suite_has_at_least_600_tests(self):
        suite = unittest.loader.TestLoader().discover(os.path.join(ROOT, "tests"))
        count = suite.countTestCases()
        self.assertGreaterEqual(count, 600)

    def test_gitignore_covers_caches_and_build_outputs(self):
        text = read_repo(os.path.join(ROOT, ".gitignore")).decode()
        for needle in ["__pycache__/", "*.py[cod]", "*.egg-info/", "build/", "dist/"]:
            self.assertIn(needle, text)

    def test_security_policy_exists_and_has_reporting_scope(self):
        text = read_repo(os.path.join(ROOT, "SECURITY.md")).decode()
        self.assertIn("Reporting a vulnerability", text)
        self.assertIn("writes outside the extraction root", text)


if __name__ == "__main__":
    unittest.main()

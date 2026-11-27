"""Tar-slip, Unicode, Windows-name, and path-confusion tests."""

from __future__ import annotations

import unittest

from pytarcage import TarCageError, TarPolicy, validate_tar_path

from _support import TarCageTestCase, simple_file_tar


class TestDirectPaths(TarCageTestCase):
    def assertPathCode(self, path: str, code: str, policy=None) -> None:
        with self.assertRaises(TarCageError) as caught:
            validate_tar_path(path, policy=policy)
        self.assertEqual(code, caught.exception.code)


def _add_path_cases(class_object, prefix: str, cases) -> None:
    for index, (path, code) in enumerate(cases):
        def test(self, path=path, code=code):
            self.assertPathCode(path, code)
        setattr(class_object, "test_%s_%03d" % (prefix, index), test)


traversal_cases = [
    ("..", "PYTARCAGE_PATH_TRAVERSAL"),
    ("../x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("../../x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("a/../x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("a/b/../../x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("a/..", "PYTARCAGE_PATH_TRAVERSAL"),
    ("./x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("a/./x", "PYTARCAGE_PATH_TRAVERSAL"),
    ("a/.", "PYTARCAGE_PATH_TRAVERSAL"),
    ("./", "PYTARCAGE_PATH_TRAVERSAL"),
    ("x/../..", "PYTARCAGE_PATH_TRAVERSAL"),
    ("x/y/z/../../../w", "PYTARCAGE_PATH_TRAVERSAL"),
]
_add_path_cases(TestDirectPaths, "traversal", traversal_cases)


absolute_cases = [
    ("/", "PYTARCAGE_ABSOLUTE_PATH"),
    ("/x", "PYTARCAGE_ABSOLUTE_PATH"),
    ("/a/b", "PYTARCAGE_ABSOLUTE_PATH"),
    ("/tmp/x", "PYTARCAGE_ABSOLUTE_PATH"),
    ("//server/share", "PYTARCAGE_UNC_PATH"),
    ("///server/share", "PYTARCAGE_UNC_PATH"),
    ("//?/C:/x", "PYTARCAGE_UNC_PATH"),
]
_add_path_cases(TestDirectPaths, "absolute_and_unc", absolute_cases)


drive_cases = []
for letter in "CcDdZz":
    drive_cases.append((letter + ":", "PYTARCAGE_DRIVE_PATH"))
    drive_cases.append((letter + ":/x", "PYTARCAGE_DRIVE_PATH"))
    drive_cases.append((letter + ":relative", "PYTARCAGE_DRIVE_PATH"))
drive_cases.extend([
    ("file:stream", "PYTARCAGE_DRIVE_PATH"),
    ("dir/file:stream", "PYTARCAGE_DRIVE_PATH"),
    ("plain:colon", "PYTARCAGE_DRIVE_PATH"),
])
_add_path_cases(TestDirectPaths, "drive", drive_cases)


backslash_cases = [
    ("a\\b", "PYTARCAGE_BACKSLASH_PATH"),
    ("\\a", "PYTARCAGE_BACKSLASH_PATH"),
    ("a\\", "PYTARCAGE_BACKSLASH_PATH"),
    ("C:\\x", "PYTARCAGE_BACKSLASH_PATH"),
    ("\\\\server\\share", "PYTARCAGE_BACKSLASH_PATH"),
    ("a/b\\c/d", "PYTARCAGE_BACKSLASH_PATH"),
]
_add_path_cases(TestDirectPaths, "backslash", backslash_cases)


reserved = ["CON", "PRN", "AUX", "NUL"] + ["COM%d" % n for n in range(1, 10)] + ["LPT%d" % n for n in range(1, 10)]
reserved_cases = []
for name in reserved:
    reserved_cases.append((name, "PYTARCAGE_RESERVED_NAME"))
    reserved_cases.append((name.lower() + ".txt", "PYTARCAGE_RESERVED_NAME"))
    reserved_cases.append(("dir/" + name.lower(), "PYTARCAGE_RESERVED_NAME"))
reserved_cases.extend([
    ("CON .txt", "PYTARCAGE_RESERVED_NAME"),
    ("con...txt", "PYTARCAGE_RESERVED_NAME"),
    ("dir/PRN .txt", "PYTARCAGE_RESERVED_NAME"),
])
_add_path_cases(TestDirectPaths, "reserved", reserved_cases)


trailing_cases = [
    ("x.", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("x ", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("x..", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("x  ", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("dir/x.", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("dir/x ", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("dir./x", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("dir /x", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("a b/c.", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("a b/c ", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
]
_add_path_cases(TestDirectPaths, "trailing", trailing_cases)


segment_cases = [
    ("a//b", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
    ("a///b", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
    ("a////b", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
    ("a/b//", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
    ("a//", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
]
_add_path_cases(TestDirectPaths, "empty_segment", segment_cases)


control_cases = []
for value in [0, 1, 7, 8, 9, 10, 11, 12, 13, 14, 27, 31, 127]:
    control_cases.append(("a" + chr(value) + "b", "PYTARCAGE_CONTROL_CHARACTER"))
for value in [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF, 0x2028, 0x2029, 0x2800, 0x115F, 0x1160, 0x3164, 0xFFA0]:
    control_cases.append(("a" + chr(value) + "b", "PYTARCAGE_CONTROL_CHARACTER"))
_add_path_cases(TestDirectPaths, "control_unicode", control_cases)


surrogate_cases = []
for value in [0xD800, 0xD801, 0xDBFF, 0xDC00, 0xDFFF]:
    surrogate_cases.append(("a" + chr(value) + "b", "PYTARCAGE_INVALID_ENCODING"))
_add_path_cases(TestDirectPaths, "surrogate", surrogate_cases)


class TestPathLimitsAndValidNames(TestDirectPaths):
    pass


def _add_limit_tests() -> None:
    for depth in [21, 22, 30, 100]:
        def test(self, depth=depth):
            path = "/".join("d" for _ in range(depth))
            self.assertPathCode(path, "PYTARCAGE_DEPTH_LIMIT")
        setattr(TestPathLimitsAndValidNames, "test_depth_limit_%03d" % depth, test)

    for component_length in [256, 300, 511]:
        def test(self, component_length=component_length):
            path = "a" * component_length
            self.assertPathCode(path, "PYTARCAGE_COMPONENT_LENGTH_LIMIT")
        setattr(TestPathLimitsAndValidNames, "test_component_limit_%03d" % component_length, test)

    for total_length in [513, 600, 1000]:
        def test(self, total_length=total_length):
            pieces = []
            remaining = total_length
            while remaining > 0:
                piece = "x" * min(100, remaining)
                pieces.append(piece)
                remaining -= len(piece) + 1
            path = "/".join(pieces)[:total_length]
            self.assertPathCode(path, "PYTARCAGE_PATH_LENGTH_LIMIT")
        setattr(TestPathLimitsAndValidNames, "test_path_length_limit_%04d" % total_length, test)

    valid_names = [
        "a",
        "a/b/c",
        "file.txt",
        "unicode-\xe9",
        "utf8-\u4e2d\u6587",
        "combining-e\u0301",
        "spaces inside/name",
        "brackets[1]/x",
        "semi;colon",
        "comma,name",
        "COM10",
        "LPT0",
        "converse",
        "contacts",
        "normal.dotx",
        "a trailing interior .part/x",
        "a/",
        "dir/",
    ]
    for index, name in enumerate(valid_names):
        def test(self, name=name):
            normalized = validate_tar_path(name)
            self.assertEqual(name.rstrip("/"), normalized)
        setattr(TestPathLimitsAndValidNames, "test_valid_name_%02d" % index, test)


_add_limit_tests()


class TestArchivePathIntegration(TarCageTestCase):
    pass


integration_cases = [
    ("../evil", "PYTARCAGE_PATH_TRAVERSAL"),
    ("/evil", "PYTARCAGE_ABSOLUTE_PATH"),
    ("C:/evil", "PYTARCAGE_DRIVE_PATH"),
    ("a\\evil", "PYTARCAGE_BACKSLASH_PATH"),
    ("a//evil", "PYTARCAGE_EMPTY_PATH_SEGMENT"),
    ("CON.txt", "PYTARCAGE_RESERVED_NAME"),
    ("evil.", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("evil ", "PYTARCAGE_TRAILING_DOT_OR_SPACE"),
    ("a\x01evil", "PYTARCAGE_CONTROL_CHARACTER"),
    ("a\u202eevil", "PYTARCAGE_CONTROL_CHARACTER"),
]
for index, (name, code) in enumerate(integration_cases):
    def test(self, name=name, code=code):
        self.assertHasFinding(simple_file_tar(name, b"x"), code)
    setattr(TestArchivePathIntegration, "test_archive_path_%02d" % index, test)


class TestCustomPathPolicy(TestDirectPaths):
    pass


def _add_custom_policy_tests() -> None:
    for depth in [1, 2, 3, 5, 10]:
        def test(self, depth=depth):
            path = "/".join("d" for _ in range(depth + 1))
            self.assertPathCode(path, "PYTARCAGE_DEPTH_LIMIT", TarPolicy(max_depth=depth))
        setattr(TestCustomPathPolicy, "test_custom_depth_%02d" % depth, test)
    for length in [10, 20, 50]:
        def test(self, length=length):
            self.assertPathCode("x" * (length + 1), "PYTARCAGE_PATH_LENGTH_LIMIT", TarPolicy(max_path_length=length, max_component_length=length))
        setattr(TestCustomPathPolicy, "test_custom_path_length_%02d" % length, test)
    for length in [5, 10, 20]:
        def test(self, length=length):
            self.assertPathCode("x" * (length + 1), "PYTARCAGE_COMPONENT_LENGTH_LIMIT", TarPolicy(max_component_length=length, max_path_length=255))
        setattr(TestCustomPathPolicy, "test_custom_component_%02d" % length, test)


_add_custom_policy_tests()


if __name__ == "__main__":
    unittest.main()

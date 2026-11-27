"""Parser acceptance and malformed-header matrix tests."""

from __future__ import annotations

import unittest

from pytarcage import ERROR_CODES, inspect_tar

from _support import (
    TarCageTestCase,
    make_entry,
    make_header,
    make_tar,
    mutate,
    mutate_first_header,
    simple_file_tar,
)


class TestValidParserMatrix(TarCageTestCase):
    pass


def _add_valid_name_tests() -> None:
    lengths = [1, 2, 7, 16, 31, 32, 63, 64, 95, 96, 99, 100]
    for length in lengths:
        def test(self, length=length):
            name = "n" * length
            report = self.assertSafe(simple_file_tar(name, b"x"))
            self.assertEqual(name, report.entries[0].name)
        setattr(TestValidParserMatrix, "test_valid_name_length_%03d" % length, test)

    names = [
        "file",
        "file.txt",
        "a/b/c.txt",
        "unicode-\xe9.txt",
        "utf8-\u4e2d\u6587.txt",
        "dots.inside.name",
        "spaces inside name",
        "brackets[1].txt",
        "semi;colon.txt",
        "comma,name.txt",
    ]
    for index, name in enumerate(names):
        def test(self, name=name):
            report = self.assertSafe(simple_file_tar(name, b"x"))
            self.assertEqual(name, report.entries[0].name)
        setattr(TestValidParserMatrix, "test_valid_unicode_and_punctuation_%02d" % index, test)


def _add_valid_size_tests() -> None:
    for size in [0, 1, 2, 15, 511, 512, 513, 1023, 1024, 2049, 4096]:
        def test(self, size=size):
            data = bytes((index % 251 for index in range(size)))
            report = self.assertSafe(simple_file_tar("data.bin", data))
            self.assertEqual(size, report.entries[0].size)
            self.assertEqual(size, report.stats.entry_bytes)
        setattr(TestValidParserMatrix, "test_valid_entry_size_%04d" % size, test)


def _add_valid_mode_tests() -> None:
    modes = [0, 0o111, 0o400, 0o444, 0o600, 0o640, 0o644, 0o700, 0o750, 0o755, 0o770, 0o777]
    for mode in modes:
        def test(self, mode=mode):
            report = self.assertSafe(simple_file_tar("mode.bin", b"x", mode=mode))
            self.assertEqual(mode, report.entries[0].mode)
        setattr(TestValidParserMatrix, "test_valid_mode_%04o" % mode, test)


def _add_valid_metadata_number_tests() -> None:
    values = [0, 1, 7, 8, 63, 64, 511, 512, 4095, 65535, 2**21]
    for index, value in enumerate(values):
        def test(self, value=value):
            report = self.assertSafe(simple_file_tar("meta.bin", b"x", uid=value, gid=value, mtime=value))
            entry = report.entries[0]
            self.assertEqual(value, entry.uid)
            self.assertEqual(value, entry.gid)
            self.assertEqual(value, entry.mtime)
        setattr(TestValidParserMatrix, "test_valid_numeric_metadata_%02d" % index, test)


def _add_format_tests() -> None:
    for archive_format in ["ustar", "gnu", "v7"]:
        def test(self, archive_format=archive_format):
            report = self.assertSafe(simple_file_tar("fmt.txt", b"x", archive_format=archive_format))
            self.assertEqual(archive_format, report.format)
            self.assertEqual(archive_format, report.entries[0].format)
        setattr(TestValidParserMatrix, "test_valid_format_" + archive_format, test)

    prefixes = ["a", "ab", "a/b", "a/b/c", "long-prefix", "u/v/w/x"]
    for index, prefix in enumerate(prefixes):
        def test(self, prefix=prefix):
            report = self.assertSafe(simple_file_tar("file.txt", b"x", prefix=prefix))
            self.assertEqual(prefix + "/file.txt", report.entries[0].name)
        setattr(TestValidParserMatrix, "test_valid_ustar_prefix_%02d" % index, test)


def _add_multi_entry_tests() -> None:
    for count in [1, 2, 3, 5, 8, 13, 21]:
        def test(self, count=count):
            parts = [make_entry("f%02d.txt" % index, bytes([index]) * (index + 1)) for index in range(count)]
            report = self.assertSafe(make_tar(parts))
            self.assertEqual(count, len(report.entries))
            self.assertEqual(count, report.stats.entries)
        setattr(TestValidParserMatrix, "test_valid_multi_entry_%02d" % count, test)


_add_valid_name_tests()
_add_valid_size_tests()
_add_valid_mode_tests()
_add_valid_metadata_number_tests()
_add_format_tests()
_add_multi_entry_tests()


class TestMalformedParserMatrix(TarCageTestCase):
    pass


def _add_bad_numeric_tests() -> None:
    fields = [
        ("mode", 100),
        ("uid", 108),
        ("gid", 116),
        ("size", 124),
        ("mtime", 136),
        ("devmajor", 329),
        ("devminor", 337),
    ]
    bad_values = [ord("8"), ord("x"), 0xFF, 0x7F]
    for field_name, offset in fields:
        for index, bad in enumerate(bad_values):
            def test(self, offset=offset, bad=bad):
                data = mutate_first_header(simple_file_tar(), offset, bad)
                self.assertHasFinding(data, "PYTARCAGE_MALFORMED_TAR")
            setattr(
                TestMalformedParserMatrix,
                "test_bad_numeric_%s_%02d" % (field_name, index),
                test,
            )


def _add_bad_checksum_tests() -> None:
    for offset in [0, 10, 50, 99, 100, 124, 156, 200]:
        def test(self, offset=offset):
            data = mutate(simple_file_tar(), offset, 1)
            self.assertHasFinding(data, "PYTARCAGE_CHECKSUM_MISMATCH")
        setattr(TestMalformedParserMatrix, "test_checksum_mutation_%03d" % offset, test)


def _add_truncation_tests() -> None:
    valid = simple_file_tar("trunc.txt", b"x" * 20)
    for length in [0, 1, 100, 511, 512, 513, 600, 1023, 1024, 1200, 1535, len(valid) - 1]:
        def test(self, length=length, valid=valid):
            self.assertHasFinding(valid[:length], "PYTARCAGE_TRUNCATED")
        setattr(TestMalformedParserMatrix, "test_truncated_at_%04d" % length, test)


def _add_eof_tests() -> None:
    trailers = [b"X", b"\x01" + b"\x00" * 511, b"garbage", b"\xff" * 512]
    for index, trailer in enumerate(trailers):
        def test(self, trailer=trailer):
            data = simple_file_tar() + trailer
            self.assertHasFinding(data, "PYTARCAGE_EOF_GARBAGE")
        setattr(TestMalformedParserMatrix, "test_eof_garbage_%02d" % index, test)

    def test_first_zero_without_second(self):
        data = make_entry("x", b"x") + b"\x00" * 512 + b"\x01" + b"\x00" * 511
        self.assertHasFinding(data, "PYTARCAGE_MALFORMED_TAR")
    TestMalformedParserMatrix.test_first_zero_without_second = test_first_zero_without_second

    def test_trailing_zeros_are_accepted(self):
        data = simple_file_tar() + b"\x00" * 2048
        self.assertSafe(data)
    TestMalformedParserMatrix.test_trailing_zeros_are_accepted = test_trailing_zeros_are_accepted

    def test_non_strict_eof_allows_trailing_bytes(self):
        data = simple_file_tar() + b"garbage"
        self.assertSafe(data, strict_eof=False)
    TestMalformedParserMatrix.test_non_strict_eof_allows_trailing_bytes = test_non_strict_eof_allows_trailing_bytes


def _add_bad_magic_tests() -> None:
    magics = [b"ustar\x001", b"ustar  0", b"notatar\x00", b"ustar\x00\x00"]
    for index, magic in enumerate(magics):
        def test(self, magic=magic):
            data = mutate_first_header(simple_file_tar(), 257, magic)
            self.assertHasFinding(data, "PYTARCAGE_UNSUPPORTED_FORMAT")
        setattr(TestMalformedParserMatrix, "test_bad_magic_%02d" % index, test)


def _add_header_shape_tests() -> None:
    def test_non_directory_trailing_slash(self):
        self.assertHasFinding(simple_file_tar("name/", b"x"), "PYTARCAGE_MALFORMED_TAR")
    TestMalformedParserMatrix.test_non_directory_trailing_slash = test_non_directory_trailing_slash

    def test_non_link_has_link_target(self):
        self.assertHasFinding(simple_file_tar("x", b"x", linkname="target"), "PYTARCAGE_MALFORMED_TAR")
    TestMalformedParserMatrix.test_non_link_has_link_target = test_non_link_has_link_target

    def test_regular_file_with_device_numbers(self):
        self.assertHasFinding(simple_file_tar("x", b"x", devmajor=1), "PYTARCAGE_MALFORMED_TAR")
    TestMalformedParserMatrix.test_regular_file_with_device_numbers = test_regular_file_with_device_numbers

    def test_directory_with_nonzero_size(self):
        data = make_tar([make_entry("dir", b"x", typeflag="5")])
        self.assertHasFinding(data, "PYTARCAGE_MALFORMED_TAR")
    TestMalformedParserMatrix.test_directory_with_nonzero_size = test_directory_with_nonzero_size

    def test_empty_archive_is_safe(self):
        report = self.assertSafe(make_tar([]))
        self.assertEqual(0, report.stats.entries)
    TestMalformedParserMatrix.test_empty_archive_is_safe = test_empty_archive_is_safe

    def test_error_codes_are_stable_and_unique(self):
        self.assertEqual(len(ERROR_CODES), len(set(ERROR_CODES)))
        self.assertTrue(all(code.startswith("PYTARCAGE_") for code in ERROR_CODES))
    TestMalformedParserMatrix.test_error_codes_are_stable_and_unique = test_error_codes_are_stable_and_unique


_add_bad_numeric_tests()
_add_bad_checksum_tests()
_add_truncation_tests()
_add_eof_tests()
_add_bad_magic_tests()
_add_header_shape_tests()


if __name__ == "__main__":
    unittest.main()

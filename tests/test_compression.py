"""Compression detection, streaming decompression, bomb, and resource-limit tests."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import tempfile
import unittest

from pytarcage import TarCageError, TarPolicy, inspect_tar

from _support import TarCageTestCase, make_entry, make_tar, simple_file_tar


def compress_with(kind: str, data: bytes) -> bytes:
    if kind == "gzip":
        return gzip.compress(data, mtime=0)
    if kind == "bzip2":
        return bz2.compress(data)
    if kind == "xz":
        return lzma.compress(data)
    return data


class TestCompressionValid(TarCageTestCase):
    pass


compression_kinds = ["gzip", "bzip2", "xz"]
for kind in compression_kinds:
    for size in [0, 1, 17, 512, 1024, 4096]:
        def test(self, kind=kind, size=size):
            raw = simple_file_tar("data.bin", bytes((i % 251 for i in range(size))))
            report = self.assertSafe(compress_with(kind, raw))
            self.assertEqual(kind, report.compression)
            self.assertEqual(len(raw), report.stats.uncompressed_bytes)
            self.assertEqual(1, report.stats.entries)
        setattr(TestCompressionValid, "test_valid_%s_size_%04d" % (kind, size), test)


class TestCompressionRejectsTrailingAndCorruption(TarCageTestCase):
    pass


def _add_trailing_tests() -> None:
    for kind in compression_kinds:
        def test_trailing_junk(self, kind=kind):
            raw = simple_file_tar("x", b"x")
            data = compress_with(kind, raw) + b"junk"
            self.assertHasFinding(data, "PYTARCAGE_COMPRESSION_FORMAT")
        setattr(TestCompressionRejectsTrailingAndCorruption, "test_%s_trailing_junk" % kind, test_trailing_junk)

        def test_concatenated_member(self, kind=kind):
            raw = simple_file_tar("x", b"x")
            compressed = compress_with(kind, raw)
            self.assertHasFinding(compressed + compressed, "PYTARCAGE_COMPRESSION_FORMAT")
        setattr(TestCompressionRejectsTrailingAndCorruption, "test_%s_concatenated" % kind, test_concatenated_member)

        def test_zero_trailer_after_compressed_stream(self, kind=kind):
            raw = simple_file_tar("x", b"x")
            compressed = compress_with(kind, raw)
            self.assertHasFinding(compressed + b"\x00" * 32, "PYTARCAGE_COMPRESSION_FORMAT")
        setattr(TestCompressionRejectsTrailingAndCorruption, "test_%s_zero_trailer" % kind, test_zero_trailer_after_compressed_stream)


_add_trailing_tests()


def _add_truncated_compressed_tests() -> None:
    raw = simple_file_tar("x", b"x" * 100)
    for kind in compression_kinds:
        compressed = compress_with(kind, raw)
        cuts = sorted(set([1, 2, max(1, len(compressed) // 2), len(compressed) - 2, len(compressed) - 1]))
        for cut in cuts:
            def test(self, compressed=compressed, cut=cut):
                report = inspect_tar(compressed[:cut])
                self.assertFalse(report.safe)
                self.assertTrue(report.findings)
            setattr(
                TestCompressionRejectsTrailingAndCorruption,
                "test_%s_truncated_%03d" % (kind, cut),
                test,
            )


_add_truncated_compressed_tests()


def _add_corruption_tests() -> None:
    raw = simple_file_tar("x", b"x" * 1000)
    for kind in compression_kinds:
        compressed = compress_with(kind, raw)
        positions = sorted(set([len(compressed) // 3, len(compressed) // 2, max(0, len(compressed) - 5)]))
        for position in positions:
            def test(self, compressed=compressed, position=position):
                mutated = bytearray(compressed)
                mutated[position] ^= 0xFF
                report = inspect_tar(bytes(mutated))
                self.assertFalse(report.safe)
                self.assertTrue(report.findings)
            setattr(
                TestCompressionRejectsTrailingAndCorruption,
                "test_%s_corrupt_%03d" % (kind, position),
                test,
            )


_add_corruption_tests()


class TestCompressionBombs(TarCageTestCase):
    pass


def _add_bomb_tests() -> None:
    zero_payload = b"\x00" * 200000
    for kind in compression_kinds:
        def test_uncompressed_cap(self, kind=kind, zero_payload=zero_payload):
            compressed = compress_with(kind, zero_payload)
            report = inspect_tar(compressed, max_uncompressed_bytes=20000, max_compression_ratio=100000.0)
            self.assertFalse(report.safe)
            self.assertIn("PYTARCAGE_UNCOMPRESSED_LIMIT", [finding.code for finding in report.findings])
        setattr(TestCompressionBombs, "test_%s_bomb_uncompressed_cap" % kind, test_uncompressed_cap)

        def test_ratio_cap(self, kind=kind, zero_payload=zero_payload):
            compressed = compress_with(kind, zero_payload)
            report = inspect_tar(compressed, max_uncompressed_bytes=300000, max_compression_ratio=10.0)
            self.assertFalse(report.safe)
            self.assertIn("PYTARCAGE_RATIO_LIMIT", [finding.code for finding in report.findings])
        setattr(TestCompressionBombs, "test_%s_bomb_ratio_cap" % kind, test_ratio_cap)


_add_bomb_tests()


class TestResourceLimits(TarCageTestCase):
    pass


def _add_limit_tests() -> None:
    for count in [1, 2, 5]:
        def test_entries_limit(self, count=count):
            parts = [make_entry("f%d" % index, b"x") for index in range(count + 1)]
            self.assertHasFinding(make_tar(parts), "PYTARCAGE_ENTRY_LIMIT", max_entries=count)
        setattr(TestResourceLimits, "test_entries_limit_%02d" % count, test_entries_limit)

    for size in [10, 100, 512]:
        def test_entry_size_limit(self, size=size):
            self.assertHasFinding(simple_file_tar("x", b"x" * size), "PYTARCAGE_ENTRY_SIZE_LIMIT", max_entry_bytes=size - 1)
        setattr(TestResourceLimits, "test_entry_size_limit_%03d" % size, test_entry_size_limit)

    raw = simple_file_tar("x", b"x" * 100)
    for cap in [100, 512, len(raw) - 1]:
        def test_compressed_cap(self, raw=raw, cap=cap):
            self.assertHasFinding(raw, "PYTARCAGE_COMPRESSED_LIMIT", max_compressed_bytes=cap)
        setattr(TestResourceLimits, "test_compressed_input_cap_%04d" % cap, test_compressed_cap)

    for cap in [100, 512, len(raw) - 1]:
        def test_uncompressed_cap(self, raw=raw, cap=cap):
            self.assertHasFinding(raw, "PYTARCAGE_UNCOMPRESSED_LIMIT", max_uncompressed_bytes=cap)
        setattr(TestResourceLimits, "test_uncompressed_cap_%04d" % cap, test_uncompressed_cap)

    def test_ratio_cap_valid_compressed_archive(self):
        compressed = gzip.compress(simple_file_tar("x", b"x" * 1000), mtime=0)
        self.assertHasFinding(compressed, "PYTARCAGE_RATIO_LIMIT", max_compression_ratio=1.1)
    TestResourceLimits.test_ratio_cap_valid_compressed_archive = test_ratio_cap_valid_compressed_archive

    def test_exact_limits_accept_small_archive(self):
        archive = simple_file_tar("x", b"x")
        report = self.assertSafe(
            archive,
            max_compressed_bytes=len(archive),
            max_uncompressed_bytes=len(archive),
            max_entry_bytes=1,
            max_entries=1,
        )
        self.assertEqual(1, report.stats.entries)
    TestResourceLimits.test_exact_limits_accept_small_archive = test_exact_limits_accept_small_archive


_add_limit_tests()


class TestInputTypes(TarCageTestCase):
    pass


def _add_input_type_tests() -> None:
    archive = simple_file_tar("input.txt", b"data")

    def test_bytes(self):
        self.assertSafe(archive)
    TestInputTypes.test_bytes = test_bytes

    def test_bytearray(self):
        self.assertSafe(bytearray(archive))
    TestInputTypes.test_bytearray = test_bytearray

    def test_memoryview(self):
        self.assertSafe(memoryview(archive))
    TestInputTypes.test_memoryview = test_memoryview

    def test_non_contiguous_memoryview(self):
        backing = bytearray(archive + b"x")
        view = memoryview(backing)[: len(archive)]
        self.assertSafe(view)
    TestInputTypes.test_non_contiguous_memoryview = test_non_contiguous_memoryview

    def test_binary_stream(self):
        self.assertSafe(io.BytesIO(archive))
    TestInputTypes.test_binary_stream = test_binary_stream

    def test_path_input(self):
        with tempfile.NamedTemporaryFile(delete=True) as handle:
            handle.write(archive)
            handle.flush()
            report = self.assertSafe(handle.name)
        self.assertEqual(1, report.stats.entries)
    TestInputTypes.test_path_input = test_path_input

    def test_bad_input_type_raises(self):
        with self.assertRaises(TarCageError) as caught:
            inspect_tar(123)
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)
    TestInputTypes.test_bad_input_type_raises = test_bad_input_type_raises

    def test_missing_path_raises(self):
        with self.assertRaises(TarCageError) as caught:
            inspect_tar("definitely-not-a-real-archive-file")
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)
    TestInputTypes.test_missing_path_raises = test_missing_path_raises

    def test_copy_cap_checked_before_large_bytearray(self):
        data = bytearray(b"x" * 1000)
        report = inspect_tar(data, max_compressed_bytes=100)
        self.assertFalse(report.safe)
        self.assertEqual("PYTARCAGE_COMPRESSED_LIMIT", report.findings[0].code)
    TestInputTypes.test_copy_cap_checked_before_large_bytearray = test_copy_cap_checked_before_large_bytearray


_add_input_type_tests()


class TestPolicyValidation(TarCageTestCase):
    pass


invalid_policy_values = [
    ("max_compressed_bytes", 0),
    ("max_uncompressed_bytes", 0),
    ("max_entry_bytes", 0),
    ("max_entries", 0),
    ("max_depth", 0),
    ("max_path_length", 0),
    ("max_component_length", 0),
    ("max_metadata_bytes", 0),
    ("max_compression_ratio", 0.5),
    ("max_compression_ratio", float("nan")),
    ("max_compression_ratio", float("inf")),
    ("allow_symlinks", 1),
    ("allow_hardlinks", 1),
    ("strict_eof", 1),
    ("overwrite", 1),
]
for index, (key, value) in enumerate(invalid_policy_values):
    def test(self, key=key, value=value):
        kwargs = {key: value}
        if key == "max_path_length":
            kwargs["max_component_length"] = 1
        with self.assertRaises(TarCageError) as caught:
            TarPolicy(**kwargs)
        self.assertEqual("PYTARCAGE_INVALID_OPTIONS", caught.exception.code)
    setattr(TestPolicyValidation, "test_invalid_policy_%02d" % index, test)


if __name__ == "__main__":
    unittest.main()

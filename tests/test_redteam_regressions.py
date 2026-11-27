"""Regression tests for defects found by adversarial security review."""

from __future__ import annotations

import os
import tempfile
import unittest

from pytarcage import TarCageError, TarPolicy, inspect_tar

from _support import (
    TarCageTestCase,
    fix_checksum,
    make_entry,
    make_tar,
    pax_metadata_entry,
    pax_record,
    simple_file_tar,
)


class TestPolicyImmutability(TarCageTestCase):
    def test_object_setattr_cannot_mutate_policy_limits(self):
        policy = TarPolicy(max_entries=2, allow_symlinks=False)
        with self.assertRaises(AttributeError):
            object.__setattr__(policy, "max_entries", 999999)
        with self.assertRaises(AttributeError):
            object.__setattr__(policy, "allow_symlinks", True)
        self.assertEqual(2, policy.max_entries)
        self.assertFalse(policy.allow_symlinks)

    def test_policy_has_no_writable_instance_dictionary(self):
        policy = TarPolicy()
        self.assertFalse(hasattr(policy, "__dict__"))


class TestStrictNumberParsing(TarCageTestCase):
    def test_leading_nul_before_numeric_digits_is_malformed(self):
        archive = bytearray(simple_file_tar("x", b"z"))
        archive[124:136] = b"\x00" * 10 + b"1\x00"
        archive[:512] = fix_checksum(bytearray(archive[:512]))
        self.assertHasFinding(bytes(archive), "PYTARCAGE_MALFORMED_TAR")

    def test_nonzero_bytes_after_fixed_string_nul_are_malformed(self):
        archive = make_tar([make_entry(b"safe\x00../evil", b"x")])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR")

    def test_pax_oversized_decimal_is_structured_rejection(self):
        raw = pax_record("size", "1" * 5000)
        archive = make_tar([
            make_entry("./PaxHeader", raw, typeflag="x"),
            make_entry("file.txt", b""),
        ])
        report = inspect_tar(archive)
        self.assertFalse(report.safe)
        self.assertIn("PYTARCAGE_PAX_MALFORMED", [finding.code for finding in report.findings])


class TestMetadataOverrideBinding(TarCageTestCase):
    def test_pax_path_cannot_extend_a_full_combined_ustar_splice(self):
        prefix = "a" * 49
        name = "b" * 50
        combined = prefix + "/" + name
        self.assertEqual(100, len(combined.encode("utf-8")))
        archive = make_tar([
            pax_metadata_entry([("path", combined + "/suffix")]),
            make_entry(name, b"x", prefix=prefix),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")

    def test_ustar_prefix_traversal_splice_is_rejected(self):
        archive = make_tar([make_entry("b", b"x", prefix="a/..")])
        self.assertHasFinding(archive, "PYTARCAGE_PATH_TRAVERSAL")

    def test_windows_device_aliases_are_rejected(self):
        for name in ["CONIN$", "CONOUT$", "COM¹", "com².txt", "lpt³"]:
            with self.subTest(name=name):
                self.assertHasFinding(simple_file_tar(name, b"x"), "PYTARCAGE_RESERVED_NAME")

    def test_pax_linkpath_traversal_override_is_rejected(self):
        target = "../" * 40 + "etc/passwd"
        archive = make_tar([
            pax_metadata_entry([("linkpath", target)]),
            make_entry("link", b"", typeflag="2", linkname=target[:100]),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_ESCAPE", allow_symlinks=True)

    def test_gnu_longlink_traversal_override_is_rejected(self):
        target = "../" * 40 + "etc/passwd"
        archive = make_tar([
            make_entry("./LongLink", target.encode("utf-8") + b"\x00", typeflag="K", archive_format="gnu"),
            make_entry("link", b"", typeflag="2", linkname="short", archive_format="gnu"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_ESCAPE", allow_symlinks=True)


class TestHostileInputSurface(TarCageTestCase):
    def test_hostile_stream_read_exception_is_typed_input_error(self):
        class ExplodingStream:
            def read(self, size=-1):
                raise RuntimeError("hostile stream")

        with self.assertRaises(TarCageError) as caught:
            inspect_tar(ExplodingStream())
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)

    def test_noncallable_stream_read_attribute_is_typed_input_error(self):
        class NoncallableRead:
            read = 3

        with self.assertRaises(TarCageError) as caught:
            inspect_tar(NoncallableRead())
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)

    def test_hostile_read_property_is_typed_input_error(self):
        class HostileReadProperty:
            def __getattribute__(self, name):
                if name == "read":
                    raise RuntimeError("hostile read property")
                return object.__getattribute__(self, name)

        with self.assertRaises(TarCageError) as caught:
            inspect_tar(HostileReadProperty())
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)

    def test_nul_source_path_is_typed_input_error(self):
        with self.assertRaises(TarCageError) as caught:
            inspect_tar("\x00")
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)

    def test_hostile_fspath_exception_is_typed_input_error(self):
        class BadPath:
            def __fspath__(self):
                raise RuntimeError("hostile fspath")

        with self.assertRaises(TarCageError) as caught:
            inspect_tar(BadPath())
        self.assertEqual("PYTARCAGE_INVALID_INPUT", caught.exception.code)

    def test_memoryview_cap_is_enforced_before_copying(self):
        data = memoryview(bytearray(b"x" * 1000))
        report = inspect_tar(data, max_compressed_bytes=100)
        self.assertFalse(report.safe)
        self.assertEqual("PYTARCAGE_COMPRESSED_LIMIT", report.findings[0].code)


if __name__ == "__main__":
    unittest.main()

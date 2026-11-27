"""Special file typeflag and permission-bit hardening tests."""

from __future__ import annotations

import unittest

from _support import TarCageTestCase, make_entry, make_tar


class TestSpecialTypes(TarCageTestCase):
    pass


special_types = [
    ("3", "character-device"),
    ("4", "block-device"),
    ("6", "fifo"),
    ("7", "contiguous-file"),
]
for typeflag, kind in special_types:
    def test_blocked(self, typeflag=typeflag):
        data = b"x" if typeflag == "7" else b""
        archive = make_tar([make_entry("special", data, typeflag=typeflag, devmajor=1 if typeflag in "34" else 0, devminor=2 if typeflag in "34" else 0)])
        self.assertHasFinding(archive, "PYTARCAGE_SPECIAL_FILE")
    setattr(TestSpecialTypes, "test_special_%s_blocked" % kind.replace("-", "_"), test_blocked)

    def test_allowed_for_inspection(self, typeflag=typeflag, kind=kind):
        data = b"x" if typeflag == "7" else b""
        archive = make_tar([make_entry("special", data, typeflag=typeflag, devmajor=1 if typeflag in "34" else 0, devminor=2 if typeflag in "34" else 0)])
        report = self.assertSafe(archive, allow_special_files=True)
        self.assertEqual(kind, report.entries[0].kind)
    setattr(TestSpecialTypes, "test_special_%s_allowed_for_inspection" % kind.replace("-", "_"), test_allowed_for_inspection)


unknown_typeflags = ["S", "A", "z", "?", "@", "X", "Y"]
for index, typeflag in enumerate(unknown_typeflags):
    def test(self, typeflag=typeflag):
        archive = make_tar([make_entry("unknown", b"", typeflag=typeflag)])
        self.assertHasFinding(archive, "PYTARCAGE_UNSUPPORTED_TYPEFLAG")
    setattr(TestSpecialTypes, "test_unknown_typeflag_%02d" % index, test)


def _add_device_tests() -> None:
    for major, minor in [(0, 0), (1, 2), (255, 255), (4095, 4095)]:
        def test(self, major=major, minor=minor):
            archive = make_tar([make_entry("dev", b"", typeflag="3", devmajor=major, devminor=minor)])
            report = self.assertSafe(archive, allow_special_files=True)
            self.assertEqual(major, report.entries[0].devmajor)
            self.assertEqual(minor, report.entries[0].devminor)
        setattr(TestSpecialTypes, "test_device_numbers_%d_%d" % (major, minor), test)

    def test_character_device_nonzero_size_rejected(self):
        archive = make_tar([make_entry("dev", b"x", typeflag="3", devmajor=1, devminor=2)])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR", allow_special_files=True)
    TestSpecialTypes.test_character_device_nonzero_size_rejected = test_character_device_nonzero_size_rejected

    def test_fifo_with_device_numbers_rejected(self):
        archive = make_tar([make_entry("fifo", b"", typeflag="6", devmajor=1)])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR", allow_special_files=True)
    TestSpecialTypes.test_fifo_with_device_numbers_rejected = test_fifo_with_device_numbers_rejected


_add_device_tests()


class TestModeBits(TarCageTestCase):
    pass


mode_bits = [0o4000, 0o2000, 0o1000, 0o6000, 0o5000, 0o3000, 0o7000, 0o7777]
for mode in mode_bits:
    def test_rejected(self, mode=mode):
        archive = make_tar([make_entry("mode", b"x", mode=mode)])
        self.assertHasFinding(archive, "PYTARCAGE_MODE_BITS")
    setattr(TestModeBits, "test_mode_%04o_rejected" % mode, test_rejected)

    def test_allowed_for_inspection(self, mode=mode):
        archive = make_tar([make_entry("mode", b"x", mode=mode)])
        report = self.assertSafe(archive, allow_special_mode_bits=True)
        self.assertEqual(mode, report.entries[0].mode)
    setattr(TestModeBits, "test_mode_%04o_allowed_for_inspection" % mode, test_allowed_for_inspection)


def _add_mode_shape_tests() -> None:
    for mode in [0o10000, 0o20000, 0o77777]:
        def test(self, mode=mode):
            archive = make_tar([make_entry("mode", b"x", mode=mode)])
            self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR", allow_special_mode_bits=True)
        setattr(TestModeBits, "test_nonpermission_mode_%05o" % mode, test)


_add_mode_shape_tests()


if __name__ == "__main__":
    unittest.main()

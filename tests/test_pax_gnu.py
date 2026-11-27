"""PAX extended-header and GNU long metadata tests."""

from __future__ import annotations

import unittest

from _support import (
    TarCageTestCase,
    gnu_metadata_entry,
    make_entry,
    make_tar,
    pax_metadata_entry,
    pax_record,
    simple_file_tar,
)


def _pax_raw_entry(raw: bytes) -> bytes:
    return make_entry("./PaxHeader", raw, typeflag="x")


def _with_file(metadata: bytes, name="file.txt", data=b"x", **kwargs) -> bytes:
    return make_tar([metadata, make_entry(name, data, **kwargs)])


class TestValidPax(TarCageTestCase):
    pass


def _add_valid_pax_tests() -> None:
    for index, value in enumerate(["same.txt", "a/b.txt", "unicode-\xe9.txt", "space name.txt", "x" * 99]):
        def test(self, value=value):
            archive = _with_file(pax_metadata_entry([("path", value)]), value)
            report = self.assertSafe(archive)
            self.assertEqual("pax", report.format)
            self.assertEqual(value, report.entries[0].name)
            self.assertIn("path", report.entries[0].pax_keys)
        setattr(TestValidPax, "test_valid_pax_path_%02d" % index, test)

    long_names = ["x" * length for length in [101, 110, 128, 150, 200]]
    for index, value in enumerate(long_names):
        def test(self, value=value):
            archive = _with_file(pax_metadata_entry([("path", value)]), value[:100])
            report = self.assertSafe(archive)
            self.assertEqual(value, report.entries[0].name)
        setattr(TestValidPax, "test_valid_pax_long_path_%02d" % index, test)

    for index, size in enumerate([0, 1, 7, 511, 512, 4096]):
        def test(self, size=size):
            data = bytes((i % 251 for i in range(size)))
            archive = make_tar([
                pax_metadata_entry([("size", str(size))]),
                make_entry("data.bin", data),
            ])
            report = self.assertSafe(archive)
            self.assertEqual(size, report.entries[0].size)
        setattr(TestValidPax, "test_valid_pax_size_%02d" % index, test)

    harmless_keys = [
        ("comment", "hello"),
        ("atime", "123"),
        ("ctime", "123"),
        ("mtime", "123"),
        ("uid", "0"),
        ("gid", "0"),
        ("uname", "user"),
        ("gname", "group"),
        ("charset", "UTF-8"),
        ("hdrcharset", "UTF-8"),
    ]
    for index, (key, value) in enumerate(harmless_keys):
        def test(self, key=key, value=value):
            archive = _with_file(pax_metadata_entry([(key, value)]))
            report = self.assertSafe(archive)
            self.assertIn(key, report.entries[0].pax_keys)
        setattr(TestValidPax, "test_valid_pax_harmless_key_%02d" % index, test)

    def test_pax_applies_only_to_next_entry(self):
        archive = make_tar([
            pax_metadata_entry([("path", "first.txt")]),
            make_entry("first.txt", b"1"),
            make_entry("second.txt", b"2"),
        ])
        report = self.assertSafe(archive)
        self.assertEqual(["first.txt", "second.txt"], [entry.name for entry in report.entries])
    TestValidPax.test_pax_applies_only_to_next_entry = test_pax_applies_only_to_next_entry

    def test_valid_global_pax_harmless_key(self):
        global_entry = make_entry("./PaxGlobal", pax_record("comment", "global"), typeflag="g")
        archive = make_tar([global_entry, make_entry("file.txt", b"x")])
        report = self.assertSafe(archive)
        self.assertEqual("pax", report.format)
        self.assertIn("comment", report.entries[0].pax_keys)
    TestValidPax.test_valid_global_pax_harmless_key = test_valid_global_pax_harmless_key

    def test_multiple_same_global_values_are_accepted(self):
        one = make_entry("g1", pax_record("comment", "same"), typeflag="g")
        two = make_entry("g2", pax_record("comment", "same"), typeflag="g")
        archive = make_tar([one, two, make_entry("file.txt", b"x")])
        self.assertSafe(archive)
    TestValidPax.test_multiple_same_global_values_are_accepted = test_multiple_same_global_values_are_accepted


_add_valid_pax_tests()


class TestMalformedPaxRecords(TarCageTestCase):
    pass


malformed_blocks = [
    b"",
    b"12 path=x",
    b"xx path=x\n",
    b"01 path=x\n",
    b"1 path=x\n",
    b"2 path=x\n",
    b"999 path=x\n",
    b"12 x\n",
    b"12 =x\n",
    b"12 p@th=x\n",
    b"12 p th=x\n",
    b"00000000001 path=x\n",
    b"12 path=x\x00\n",
    b"12 path=x\x01\n",
    b"12 path=x\x7f\n",
    b"12 path=\xff\n",
    b"12 \xff=x\n",
    pax_record("path", "x") + pax_record("path", "y"),
    pax_record("size", "01"),
    pax_record("size", "-1"),
    pax_record("size", "+1"),
    pax_record("size", "1x"),
    pax_record("size", str(1 << 80)),
]
for index, raw in enumerate(malformed_blocks):
    def test(self, raw=raw):
        archive = _with_file(_pax_raw_entry(raw))
        codes = [finding.code for finding in archive and __import__("pytarcage").inspect_tar(archive).findings]
        self.assertTrue("PYTARCAGE_PAX_MALFORMED" in codes or "PYTARCAGE_MALFORMED_TAR" in codes, codes)
    setattr(TestMalformedPaxRecords, "test_malformed_pax_block_%02d" % index, test)


class TestPaxConflicts(TarCageTestCase):
    pass


def _add_conflict_tests() -> None:
    header_names = ["other.txt", "x", "a/b/c.txt", "z" * 99]
    for index, header_name in enumerate(header_names):
        def test(self, header_name=header_name):
            archive = _with_file(pax_metadata_entry([("path", "real.txt")]), header_name)
            self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
        setattr(TestPaxConflicts, "test_pax_path_conflict_%02d" % index, test)

    for index, size in enumerate([0, 2, 10, 100]):
        def test(self, size=size):
            archive = make_tar([
                pax_metadata_entry([("size", str(size + 1))]),
                make_entry("file.txt", b"x" * size),
            ])
            self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
        setattr(TestPaxConflicts, "test_pax_size_conflict_%02d" % index, test)

    def test_long_header_not_prefix_is_conflict(self):
        pax_path = "z" * 120
        header_name = "x" * 100
        archive = _with_file(pax_metadata_entry([("path", pax_path)]), header_name)
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
    TestPaxConflicts.test_long_header_not_prefix_is_conflict = test_long_header_not_prefix_is_conflict

    def test_duplicate_x_blocks_are_rejected(self):
        archive = make_tar([
            pax_metadata_entry([("comment", "one")]),
            pax_metadata_entry([("comment", "two")]),
            make_entry("file.txt", b"x"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
    TestPaxConflicts.test_duplicate_x_blocks_are_rejected = test_duplicate_x_blocks_are_rejected

    def test_conflicting_global_values_are_rejected(self):
        one = make_entry("g1", pax_record("comment", "one"), typeflag="g")
        two = make_entry("g2", pax_record("comment", "two"), typeflag="g")
        archive = make_tar([one, two, make_entry("file.txt", b"x")])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
    TestPaxConflicts.test_conflicting_global_values_are_rejected = test_conflicting_global_values_are_rejected

    for key in ["path", "linkpath", "size"]:
        def test(self, key=key):
            global_entry = make_entry("g", pax_record(key, "x" if key != "size" else "0"), typeflag="g")
            archive = make_tar([global_entry, make_entry("file.txt", b"")])
            self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
        setattr(TestPaxConflicts, "test_global_critical_key_" + key, test)

    def test_sparse_pax_key_is_rejected(self):
        archive = _with_file(pax_metadata_entry([("GNU.sparse.size", "1")]))
        self.assertHasFinding(archive, "PYTARCAGE_UNSUPPORTED_FORMAT")
    TestPaxConflicts.test_sparse_pax_key_is_rejected = test_sparse_pax_key_is_rejected



    def dangling_x_metadata_rejected(self):
        archive = make_tar([pax_metadata_entry([("comment", "x")])])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR")
    TestPaxConflicts.test_dangling_x_metadata_rejected = dangling_x_metadata_rejected

    def dangling_gnu_longname_rejected(self):
        archive = make_tar([gnu_metadata_entry("L", "name.txt")])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR")
    TestPaxConflicts.test_dangling_gnu_longname_rejected = dangling_gnu_longname_rejected

_add_conflict_tests()


class TestPaxAndGnuLinks(TarCageTestCase):
    pass


def _add_link_metadata_tests() -> None:
    def valid_linkpath(self):
        archive = make_tar([
            pax_metadata_entry([("linkpath", "target.txt")]),
            make_entry("link", b"", typeflag="2", linkname="target.txt"),
        ])
        report = self.assertSafe(archive, allow_symlinks=True)
        self.assertEqual("target.txt", report.entries[0].linkname)
    TestPaxAndGnuLinks.test_valid_linkpath = valid_linkpath

    def conflicting_linkpath(self):
        archive = make_tar([
            pax_metadata_entry([("linkpath", "real-target.txt")]),
            make_entry("link", b"", typeflag="2", linkname="header-target.txt"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT", allow_symlinks=True)
    TestPaxAndGnuLinks.test_conflicting_linkpath = conflicting_linkpath

    def gnu_longlink_valid(self):
        archive = make_tar([
            gnu_metadata_entry("K", "long-target.txt"),
            make_entry("link", b"", typeflag="2", linkname="x", archive_format="gnu"),
        ])
        report = self.assertSafe(archive, allow_symlinks=True)
        self.assertEqual("long-target.txt", report.entries[0].linkname)
        self.assertTrue(report.entries[0].uses_gnu_longlink)
    TestPaxAndGnuLinks.test_gnu_longlink_valid = gnu_longlink_valid

    def gnu_longlink_conflict(self):
        archive = make_tar([
            gnu_metadata_entry("K", "gnu-target.txt"),
            pax_metadata_entry([("linkpath", "pax-target.txt")]),
            make_entry("link", b"", typeflag="2", linkname="x", archive_format="gnu"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT", allow_symlinks=True)
    TestPaxAndGnuLinks.test_gnu_longlink_conflict = gnu_longlink_conflict


_add_link_metadata_tests()


class TestGnuLongNames(TarCageTestCase):
    pass


def _add_gnu_tests() -> None:
    for index, length in enumerate([10, 99, 100, 101, 128, 200]):
        def test(self, length=length):
            value = "g" * length
            archive = make_tar([
                gnu_metadata_entry("L", value),
                make_entry("short", b"x", archive_format="gnu"),
            ])
            report = self.assertSafe(archive)
            self.assertEqual(value, report.entries[0].name)
            self.assertEqual("gnu", report.format)
            self.assertTrue(report.entries[0].uses_gnu_longname)
        setattr(TestGnuLongNames, "test_gnu_longname_length_%03d" % length, test)

    malformed_payloads = [
        b"",
        b"x",
        b"no-null",
        b"\x00",
        b"a\x00b\x00",
    ]
    for index, payload in enumerate(malformed_payloads):
        def test(self, payload=payload):
            archive = make_tar([
                make_entry("./LongName", payload, typeflag="L", archive_format="gnu"),
                make_entry("file", b"x", archive_format="gnu"),
            ])
            self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR")
        setattr(TestGnuLongNames, "test_malformed_longname_%02d" % index, test)

    def duplicate_longname(self):
        archive = make_tar([
            gnu_metadata_entry("L", "one.txt"),
            gnu_metadata_entry("L", "two.txt"),
            make_entry("file", b"x", archive_format="gnu"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
    TestGnuLongNames.test_duplicate_longname = duplicate_longname

    def duplicate_longlink(self):
        archive = make_tar([
            gnu_metadata_entry("K", "one.txt"),
            gnu_metadata_entry("K", "two.txt"),
            make_entry("link", b"", typeflag="2", archive_format="gnu"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT", allow_symlinks=True)
    TestGnuLongNames.test_duplicate_longlink = duplicate_longlink

    def gnu_pax_same_name_accepted(self):
        archive = make_tar([
            gnu_metadata_entry("L", "same.txt"),
            pax_metadata_entry([("path", "same.txt")]),
            make_entry("same.txt", b"x", archive_format="gnu"),
        ])
        self.assertSafe(archive)
    TestGnuLongNames.test_gnu_pax_same_name_accepted = gnu_pax_same_name_accepted

    def gnu_pax_different_name_rejected(self):
        archive = make_tar([
            gnu_metadata_entry("L", "gnu.txt"),
            pax_metadata_entry([("path", "pax.txt")]),
            make_entry("pax.txt", b"x", archive_format="gnu"),
        ])
        self.assertHasFinding(archive, "PYTARCAGE_PAX_CONFLICT")
    TestGnuLongNames.test_gnu_pax_different_name_rejected = gnu_pax_different_name_rejected


_add_gnu_tests()


class TestMetadataLimits(TarCageTestCase):
    pass


def _add_metadata_limit_tests() -> None:
    for limit in [8, 16, 32, 64]:
        def test(self, limit=limit):
            archive = _with_file(pax_metadata_entry([("comment", "x" * 80)]))
            self.assertHasFinding(archive, "PYTARCAGE_METADATA_LIMIT", max_metadata_bytes=limit)
        setattr(TestMetadataLimits, "test_metadata_limit_%02d" % limit, test)

    for count in [2, 4, 8]:
        def test(self, count=count):
            parts = []
            for index in range(count):
                parts.append(pax_metadata_entry([("comment%d" % index, "x" * 20)]))
                parts.append(make_entry("f%d" % index, b"x"))
            self.assertHasFinding(make_tar(parts), "PYTARCAGE_METADATA_LIMIT", max_metadata_bytes=50)
        setattr(TestMetadataLimits, "test_metadata_cumulative_%02d" % count, test)


_add_metadata_limit_tests()


if __name__ == "__main__":
    unittest.main()

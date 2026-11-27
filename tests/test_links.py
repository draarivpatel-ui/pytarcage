"""Symlink, hardlink, duplicate, and cross-entry collision tests."""

from __future__ import annotations

import unittest

from _support import TarCageTestCase, make_entry, make_tar


def file_entry(name="target.txt", data=b"x"):
    return make_entry(name, data)


def sym_entry(name="link", target="target.txt"):
    return make_entry(name, b"", typeflag="2", linkname=target)


def hard_entry(name="hard", target="target.txt"):
    return make_entry(name, b"", typeflag="1", linkname=target)


def dir_entry(name="dir"):
    return make_entry(name, b"", typeflag="5", mode=0o755)


class TestSymlinkInspection(TarCageTestCase):
    pass


valid_symlinks = [
    ("s", "f"),
    ("s", "./f"),
    ("dir/s", "../f"),
    ("dir/sub/s", "../../f"),
    ("dir/s", "f"),
    ("dir/s", "./f"),
    ("dir/s", "sub/f"),
    ("dir/sub/s", "../f"),
    ("a/b/c/s", "../../../x/y"),
    ("dir/s", "deeply/nested/target"),
]
for index, (name, target) in enumerate(valid_symlinks):
    def test(self, name=name, target=target):
        archive = make_tar([file_entry("f"), sym_entry(name, target)])
        report = self.assertSafe(archive, allow_symlinks=True)
        entry = [item for item in report.entries if item.kind == "symlink"][0]
        self.assertEqual(target, entry.linkname)
    setattr(TestSymlinkInspection, "test_valid_symlink_%02d" % index, test)


escape_symlinks = [
    ("s", ".."),
    ("s", "../f"),
    ("s", "../../f"),
    ("dir/s", "../../f"),
    ("dir/sub/s", "../../../f"),
    ("s", "/etc/passwd"),
    ("s", "//server/share"),
    ("s", "C:/x"),
    ("s", "C:x"),
    ("s", "a\\b"),
    ("s", "a\x01b"),
    ("s", ""),
    ("s", "."),
    ("dir/s", "a//b"),
]
for index, (name, target) in enumerate(escape_symlinks):
    def test(self, name=name, target=target):
        archive = make_tar([file_entry("f"), sym_entry(name, target)])
        report = __import__("pytarcage").inspect_tar(archive, allow_symlinks=True)
        self.assertFalse(report.safe)
        self.assertTrue(report.findings)
    setattr(TestSymlinkInspection, "test_bad_symlink_%02d" % index, test)


def _add_symlink_structure_tests() -> None:
    def default_symlink_blocked(self):
        self.assertHasFinding(make_tar([file_entry(), sym_entry()]), "PYTARCAGE_SYMLINK")
    TestSymlinkInspection.test_default_symlink_blocked = default_symlink_blocked

    def symlink_cycle_two_nodes(self):
        archive = make_tar([sym_entry("s1", "s2"), sym_entry("s2", "s1")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_cycle_two_nodes = symlink_cycle_two_nodes

    def symlink_cycle_self(self):
        archive = make_tar([sym_entry("s", "s")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_cycle_self = symlink_cycle_self

    def symlink_chain_inside_accepted(self):
        archive = make_tar([file_entry("f"), sym_entry("s1", "s2"), sym_entry("s2", "f")])
        self.assertSafe(archive, allow_symlinks=True)
    TestSymlinkInspection.test_symlink_chain_inside_accepted = symlink_chain_inside_accepted

    def symlink_indirect_descendant_cycle_rejected(self):
        archive = make_tar([sym_entry("a", "b"), sym_entry("b", "a/child")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_indirect_descendant_cycle_rejected = symlink_indirect_descendant_cycle_rejected

    def symlink_nested_target_chain_inside_accepted(self):
        archive = make_tar([file_entry("f"), sym_entry("a", "b"), sym_entry("b", "c/f"), dir_entry("c"), file_entry("c/f")])
        self.assertSafe(archive, allow_symlinks=True)
    TestSymlinkInspection.test_symlink_nested_target_chain_inside_accepted = symlink_nested_target_chain_inside_accepted

    def symlink_may_point_to_missing_inside_path(self):
        archive = make_tar([sym_entry("s", "missing-but-inside")])
        self.assertSafe(archive, allow_symlinks=True)
    TestSymlinkInspection.test_symlink_may_point_to_missing_inside_path = symlink_may_point_to_missing_inside_path

    def symlink_empty_type_size_rejected(self):
        archive = make_tar([make_entry("s", b"x", typeflag="2", linkname="f")])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_empty_type_size_rejected = symlink_empty_type_size_rejected



    def symlink_to_parent_directory_is_cycle(self):
        archive = make_tar([sym_entry("dir/s", ".")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_to_parent_directory_is_cycle = symlink_to_parent_directory_is_cycle

    def symlink_to_own_descendant_is_rejected(self):
        archive = make_tar([sym_entry("dir/s", "s/x")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_symlinks=True)
    TestSymlinkInspection.test_symlink_to_own_descendant_is_rejected = symlink_to_own_descendant_is_rejected

_add_symlink_structure_tests()


class TestHardlinkInspection(TarCageTestCase):
    pass


valid_hardlinks = [
    ("h", "f"),
    ("h", "./f"),
    ("dir/h", "nested/../f"),
    ("dir/h", "dir/../f"),
    ("h2", "h1"),
]
for index, (name, target) in enumerate(valid_hardlinks):
    def test(self, name=name, target=target):
        parts = [file_entry("f")]
        if target == "h1":
            parts.append(hard_entry("h1", "f"))
        parts.append(hard_entry(name, target))
        report = self.assertSafe(make_tar(parts), allow_hardlinks=True)
        self.assertTrue(any(entry.kind == "hardlink" for entry in report.entries))
    setattr(TestHardlinkInspection, "test_valid_hardlink_%02d" % index, test)


bad_hardlink_targets = ["missing", "../f", "/f", "C:/f", "a\\f", "", "a\x01f"]
for index, target in enumerate(bad_hardlink_targets):
    def test(self, target=target):
        archive = make_tar([file_entry("f"), hard_entry("h", target)])
        report = __import__("pytarcage").inspect_tar(archive, allow_hardlinks=True)
        self.assertFalse(report.safe)
        self.assertTrue(report.findings)
    setattr(TestHardlinkInspection, "test_bad_hardlink_target_%02d" % index, test)


def _add_hardlink_structure_tests() -> None:
    def default_hardlink_blocked(self):
        self.assertHasFinding(make_tar([file_entry(), hard_entry()]), "PYTARCAGE_HARDLINK")
    TestHardlinkInspection.test_default_hardlink_blocked = default_hardlink_blocked

    def hardlink_missing_target(self):
        archive = make_tar([file_entry("f"), hard_entry("h", "missing")])
        self.assertHasFinding(archive, "PYTARCAGE_HARDLINK", allow_hardlinks=True)
    TestHardlinkInspection.test_hardlink_missing_target = hardlink_missing_target

    def hardlink_to_directory(self):
        archive = make_tar([dir_entry("d"), hard_entry("h", "d")])
        self.assertHasFinding(archive, "PYTARCAGE_HARDLINK", allow_hardlinks=True)
    TestHardlinkInspection.test_hardlink_to_directory = hardlink_to_directory

    def hardlink_to_symlink(self):
        archive = make_tar([file_entry("f"), sym_entry("s", "f"), hard_entry("h", "s")])
        self.assertHasFinding(archive, "PYTARCAGE_HARDLINK", allow_hardlinks=True, allow_symlinks=True)
    TestHardlinkInspection.test_hardlink_to_symlink = hardlink_to_symlink

    def hardlink_cycle(self):
        archive = make_tar([hard_entry("h1", "h2"), hard_entry("h2", "h1")])
        self.assertHasFinding(archive, "PYTARCAGE_LINK_CYCLE", allow_hardlinks=True)
    TestHardlinkInspection.test_hardlink_cycle = hardlink_cycle

    def forward_hardlink_accepted(self):
        archive = make_tar([hard_entry("h", "f"), file_entry("f")])
        self.assertSafe(archive, allow_hardlinks=True)
    TestHardlinkInspection.test_forward_hardlink_accepted = forward_hardlink_accepted

    def hardlink_nonzero_size_rejected(self):
        archive = make_tar([file_entry("f"), make_entry("h", b"x", typeflag="1", linkname="f")])
        self.assertHasFinding(archive, "PYTARCAGE_MALFORMED_TAR", allow_hardlinks=True)
    TestHardlinkInspection.test_hardlink_nonzero_size_rejected = hardlink_nonzero_size_rejected


_add_hardlink_structure_tests()


class TestCrossEntryCollisions(TarCageTestCase):
    pass


def _add_collision_tests() -> None:
    def exact_duplicate_rejected(self):
        archive = make_tar([file_entry("same"), file_entry("same")])
        self.assertHasFinding(archive, "PYTARCAGE_DUPLICATE_PATH")
    TestCrossEntryCollisions.test_exact_duplicate_rejected = exact_duplicate_rejected

    def exact_duplicate_can_be_relaxed_for_inspection(self):
        archive = make_tar([file_entry("same"), file_entry("same")])
        self.assertSafe(archive, reject_duplicates=False)
    TestCrossEntryCollisions.test_exact_duplicate_can_be_relaxed_for_inspection = exact_duplicate_can_be_relaxed_for_inspection

    case_pairs = [
        ("Foo.txt", "foo.txt"),
        ("A/B.txt", "a/b.txt"),
        ("READ.MD", "read.md"),
        ("XyZ", "xYz"),
    ]
    for index, (one, two) in enumerate(case_pairs):
        def test(self, one=one, two=two):
            archive = make_tar([file_entry(one), file_entry(two)])
            self.assertHasFinding(archive, "PYTARCAGE_DUPLICATE_PATH")
        setattr(TestCrossEntryCollisions, "test_case_collision_%02d" % index, test)

    def unicode_nfc_nfd_collision(self):
        archive = make_tar([file_entry("caf\xe9"), file_entry("cafe\u0301")])
        self.assertHasFinding(archive, "PYTARCAGE_DUPLICATE_PATH")
    TestCrossEntryCollisions.test_unicode_nfc_nfd_collision = unicode_nfc_nfd_collision

    def case_collision_can_be_relaxed(self):
        archive = make_tar([file_entry("Foo"), file_entry("foo")])
        self.assertSafe(archive, case_insensitive_duplicates=False)
    TestCrossEntryCollisions.test_case_collision_can_be_relaxed = case_collision_can_be_relaxed

    def file_as_ancestor_rejected(self):
        archive = make_tar([file_entry("parent"), file_entry("parent/child")])
        self.assertHasFinding(archive, "PYTARCAGE_FILE_DIRECTORY_COLLISION")
    TestCrossEntryCollisions.test_file_as_ancestor_rejected = file_as_ancestor_rejected

    def symlink_as_ancestor_rejected(self):
        archive = make_tar([file_entry("f"), sym_entry("parent", "f"), file_entry("parent/child")])
        self.assertHasFinding(archive, "PYTARCAGE_FILE_DIRECTORY_COLLISION", allow_symlinks=True)
    TestCrossEntryCollisions.test_symlink_as_ancestor_rejected = symlink_as_ancestor_rejected

    def directory_as_ancestor_accepted(self):
        archive = make_tar([dir_entry("parent"), file_entry("parent/child")])
        self.assertSafe(archive)
    TestCrossEntryCollisions.test_directory_as_ancestor_accepted = directory_as_ancestor_accepted

    def implicit_directory_ancestor_accepted(self):
        archive = make_tar([file_entry("parent/child")])
        self.assertSafe(archive)
    TestCrossEntryCollisions.test_implicit_directory_ancestor_accepted = implicit_directory_ancestor_accepted

    def file_directory_same_path_collision(self):
        archive = make_tar([file_entry("same"), dir_entry("same")])
        self.assertHasFinding(archive, "PYTARCAGE_FILE_DIRECTORY_COLLISION", reject_duplicates=False)
    TestCrossEntryCollisions.test_file_directory_same_path_collision = file_directory_same_path_collision

    def nested_case_collision(self):
        archive = make_tar([file_entry("Dir/Child"), file_entry("dir/child")])
        self.assertHasFinding(archive, "PYTARCAGE_DUPLICATE_PATH")
    TestCrossEntryCollisions.test_nested_case_collision = nested_case_collision


_add_collision_tests()


if __name__ == "__main__":
    unittest.main()

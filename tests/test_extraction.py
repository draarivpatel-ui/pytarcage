"""Real temporary-directory safe extraction tests."""

from __future__ import annotations

import gzip
import importlib
import os
import stat
import tempfile
import unittest
import unittest.mock

from pytarcage import TarCageError, TarPolicy, extract_tar

from _support import TarCageTestCase, make_entry, make_tar, simple_file_tar


def file_entry(name, data=b"x", mode=0o644):
    return make_entry(name, data, mode=mode)


def dir_entry(name, mode=0o755):
    return make_entry(name, b"", typeflag="5", mode=mode)


def sym_entry(name, target):
    return make_entry(name, b"", typeflag="2", linkname=target)


def hard_entry(name, target):
    return make_entry(name, b"", typeflag="1", linkname=target)


class ExtractionCase(TarCageTestCase):
    def extract_to_temp(self, archive, **options):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        result = extract_tar(archive, temp.name, **options)
        return result, temp.name


class TestBasicExtraction(ExtractionCase):
    pass


def _add_basic_extraction_tests() -> None:
    payloads = [b"", b"x", b"hello world", bytes(range(256)), b"x" * 65536, b"x" * 100000]
    for index, payload in enumerate(payloads):
        def test(self, payload=payload):
            result, root = self.extract_to_temp(simple_file_tar("data.bin", payload))
            self.assertEqual(1, result.files_written)
            self.assertEqual(len(payload), result.bytes_written)
            with open(os.path.join(root, "data.bin"), "rb") as handle:
                self.assertEqual(payload, handle.read())
        setattr(TestBasicExtraction, "test_file_payload_%02d" % index, test)

    names = ["file.txt", "a/b/c.txt", "unicode-\xe9.txt", "space name.txt", "deep/very/nested/path/file"]
    for index, name in enumerate(names):
        def test(self, name=name):
            result, root = self.extract_to_temp(simple_file_tar(name, b"content"))
            destination = os.path.join(root, *name.split("/"))
            self.assertTrue(os.path.isfile(destination))
        setattr(TestBasicExtraction, "test_file_name_%02d" % index, test)

    def test_explicit_directories(self):
        archive = make_tar([dir_entry("a"), dir_entry("a/b"), file_entry("a/b/file", b"x")])
        result, root = self.extract_to_temp(archive)
        self.assertTrue(os.path.isdir(os.path.join(root, "a", "b")))
        self.assertEqual(3, result.entries_written)
    TestBasicExtraction.test_explicit_directories = test_explicit_directories

    def test_empty_archive_extracts_nothing(self):
        result, root = self.extract_to_temp(make_tar([]))
        self.assertEqual(0, result.entries_written)
        self.assertEqual([], os.listdir(root))
    TestBasicExtraction.test_empty_archive_extracts_nothing = test_empty_archive_extracts_nothing

    def test_gzip_path_source(self):
        archive = gzip.compress(simple_file_tar("x", b"x"), mtime=0)
        result, root = self.extract_to_temp(archive)
        self.assertEqual("gzip", result.report.compression)
        self.assertTrue(os.path.isfile(os.path.join(root, "x")))
    TestBasicExtraction.test_gzip_path_source = test_gzip_path_source

    def test_dry_run_writes_nothing(self):
        archive = make_tar([dir_entry("a"), file_entry("a/x", b"x")])
        result, root = self.extract_to_temp(archive, dry_run=True)
        self.assertTrue(result.dry_run)
        self.assertEqual([], os.listdir(root))
        self.assertEqual(2, result.entries_written)
    TestBasicExtraction.test_dry_run_writes_nothing = test_dry_run_writes_nothing


_add_basic_extraction_tests()


class TestStripComponents(ExtractionCase):
    pass


def _add_strip_tests() -> None:
    archive = make_tar([
        dir_entry("root"),
        file_entry("root/a.txt", b"a"),
        file_entry("root/nested/b.txt", b"b"),
    ])
    for strip in [0, 1]:
        def test(self, archive=archive, strip=strip):
            result, root = self.extract_to_temp(archive, strip_components=strip)
            if strip == 0:
                self.assertTrue(os.path.isfile(os.path.join(root, "root", "a.txt")))
            else:
                self.assertTrue(os.path.isfile(os.path.join(root, "a.txt")))
                self.assertTrue(os.path.isfile(os.path.join(root, "nested", "b.txt")))
                self.assertIn("root", result.skipped)
        setattr(TestStripComponents, "test_strip_%d" % strip, test)

    def test_strip_skips_shallow_file(self):
        archive = make_tar([file_entry("shallow", b"x"), file_entry("deep/file", b"y")])
        result, root = self.extract_to_temp(archive, strip_components=1)
        self.assertIn("shallow", result.skipped)
        self.assertFalse(os.path.exists(os.path.join(root, "shallow")))
        self.assertTrue(os.path.isfile(os.path.join(root, "file")))
    TestStripComponents.test_strip_skips_shallow_file = test_strip_skips_shallow_file

    def test_strip_collision_rejected(self):
        archive = make_tar([file_entry("a/same", b"1"), file_entry("b/same", b"2")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, strip_components=1)
            self.assertEqual("PYTARCAGE_EXTRACTION_COLLISION", caught.exception.code)
    TestStripComponents.test_strip_collision_rejected = test_strip_collision_rejected

    def test_strip_file_ancestor_collision_rejected_before_writes(self):
        archive = make_tar([file_entry("a/same", b"1"), file_entry("b/same/child", b"2")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, strip_components=1)
            self.assertEqual("PYTARCAGE_EXTRACTION_COLLISION", caught.exception.code)
            self.assertEqual([], os.listdir(root))
    TestStripComponents.test_strip_file_ancestor_collision_rejected_before_writes = test_strip_file_ancestor_collision_rejected_before_writes

    def test_strip_case_collision_rejected_before_writes(self):
        archive = make_tar([file_entry("a/Foo", b"1"), file_entry("b/foo", b"2")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, strip_components=1)
            self.assertEqual("PYTARCAGE_EXTRACTION_COLLISION", caught.exception.code)
            self.assertEqual([], os.listdir(root))
    TestStripComponents.test_strip_case_collision_rejected_before_writes = test_strip_case_collision_rejected_before_writes

    def test_negative_strip_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError):
                extract_tar(make_tar([]), root, strip_components=-1)
    TestStripComponents.test_negative_strip_rejected = test_negative_strip_rejected


_add_strip_tests()


class TestDestinationConflicts(ExtractionCase):
    pass


def _add_destination_tests() -> None:
    def existing_file_no_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "x"), "wb") as handle:
                handle.write(b"old")
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("x", b"new"), root)
            self.assertEqual("PYTARCAGE_EXTRACTION_OVERWRITE", caught.exception.code)
            with open(os.path.join(root, "x"), "rb") as handle:
                self.assertEqual(b"old", handle.read())
    TestDestinationConflicts.test_existing_file_no_overwrite = existing_file_no_overwrite

    def existing_file_overwrite(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "x"), "wb") as handle:
                handle.write(b"old")
            result = extract_tar(simple_file_tar("x", b"new"), root, policy=TarPolicy(overwrite=True))
            self.assertEqual(1, result.files_written)
            with open(os.path.join(root, "x"), "rb") as handle:
                self.assertEqual(b"new", handle.read())
    TestDestinationConflicts.test_existing_file_overwrite = existing_file_overwrite

    def existing_symlink_file_never_overwritten(self):
        with tempfile.TemporaryDirectory() as root:
            outside = os.path.join(root, "outside")
            with open(outside, "wb") as handle:
                handle.write(b"outside")
            os.symlink("outside", os.path.join(root, "x"))
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("x", b"new"), root, policy=TarPolicy(overwrite=True))
            self.assertEqual("PYTARCAGE_EXTRACTION_SYMLINK", caught.exception.code)
            self.assertTrue(os.path.islink(os.path.join(root, "x")))
    TestDestinationConflicts.test_existing_symlink_file_never_overwritten = existing_symlink_file_never_overwritten

    def existing_directory_at_file_path(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "x"))
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("x", b"new"), root)
            self.assertEqual("PYTARCAGE_EXTRACTION_COLLISION", caught.exception.code)
    TestDestinationConflicts.test_existing_directory_at_file_path = existing_directory_at_file_path

    def missing_destination_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            missing = os.path.join(root, "missing")
            with self.assertRaises(TarCageError):
                extract_tar(simple_file_tar("x", b"x"), missing)
    TestDestinationConflicts.test_missing_destination_rejected = missing_destination_rejected

    def file_destination_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "file")
            with open(path, "wb") as handle:
                handle.write(b"x")
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("x", b"x"), path)
            self.assertEqual("PYTARCAGE_EXTRACTION_COLLISION", caught.exception.code)
    TestDestinationConflicts.test_file_destination_rejected = file_destination_rejected

    def symlink_destination_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            real = os.path.join(root, "real")
            os.mkdir(real)
            link = os.path.join(root, "link")
            os.symlink("real", link)
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("x", b"x"), link)
            self.assertEqual("PYTARCAGE_EXTRACTION_SYMLINK", caught.exception.code)
    TestDestinationConflicts.test_symlink_destination_rejected = symlink_destination_rejected

    def preexisting_parent_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            outside = os.path.join(root, "outside")
            os.mkdir(outside)
            os.symlink("outside", os.path.join(root, "parent"))
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("parent/x", b"x"), root)
            self.assertEqual("PYTARCAGE_EXTRACTION_SYMLINK", caught.exception.code)
            self.assertFalse(os.path.exists(os.path.join(outside, "x")))
    TestDestinationConflicts.test_preexisting_parent_symlink_rejected = preexisting_parent_symlink_rejected

    def unsafe_archive_refused_before_write(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(simple_file_tar("../evil", b"x"), root)
            self.assertEqual("PYTARCAGE_EXTRACTION_REFUSED", caught.exception.code)
            self.assertEqual([], os.listdir(root))
    TestDestinationConflicts.test_unsafe_archive_refused_before_write = unsafe_archive_refused_before_write


_add_destination_tests()


class TestModesAndTypes(ExtractionCase):
    pass


def _add_mode_tests() -> None:
    for mode in [0o600, 0o640, 0o644, 0o700, 0o777]:
        def test_default_hardening(self, mode=mode):
            result, root = self.extract_to_temp(simple_file_tar("mode", b"x", mode=mode))
            actual = stat.S_IMODE(os.lstat(os.path.join(root, "mode")).st_mode)
            self.assertEqual(0o644, actual)
        setattr(TestModesAndTypes, "test_default_file_mode_%04o" % mode, test_default_hardening)

        def test_preserve_clamped(self, mode=mode):
            result, root = self.extract_to_temp(
                simple_file_tar("mode", b"x", mode=mode),
                policy=TarPolicy(preserve_permissions=True),
            )
            actual = stat.S_IMODE(os.lstat(os.path.join(root, "mode")).st_mode)
            expected = (mode & 0o777 & ~0o022) | 0o600
            self.assertEqual(expected, actual)
        setattr(TestModesAndTypes, "test_preserve_file_mode_%04o" % mode, test_preserve_clamped)

    def test_directory_mode_hardened(self):
        archive = make_tar([dir_entry("d", mode=0o777), file_entry("d/x", b"x")])
        result, root = self.extract_to_temp(archive)
        actual = stat.S_IMODE(os.lstat(os.path.join(root, "d")).st_mode)
        self.assertEqual(0o755, actual)
    TestModesAndTypes.test_directory_mode_hardened = test_directory_mode_hardened

    def test_special_file_never_extracted_even_when_inspection_relaxed(self):
        archive = make_tar([make_entry("fifo", b"", typeflag="6")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, policy=TarPolicy(allow_special_files=True))
            self.assertEqual("PYTARCAGE_EXTRACTION_REFUSED", caught.exception.code)
            self.assertEqual([], os.listdir(root))
    TestModesAndTypes.test_special_file_never_extracted_even_when_inspection_relaxed = test_special_file_never_extracted_even_when_inspection_relaxed


_add_mode_tests()


class TestExtractionSourceSnapshot(ExtractionCase):
    def test_path_source_is_snapshotted_before_both_passes(self):
        good = simple_file_tar("good", b"good")
        evil = simple_file_tar("evil", b"evil")
        extract_module = importlib.import_module("pytarcage.extract")
        real_inspect_factory = extract_module._inspect_factory
        with tempfile.TemporaryDirectory() as source_dir, tempfile.TemporaryDirectory() as root:
            source_path = os.path.join(source_dir, "archive.tar")
            with open(source_path, "wb") as handle:
                handle.write(good)

            def replace_after_first_pass(factory, policy):
                report = real_inspect_factory(factory, policy)
                with open(source_path, "wb") as handle:
                    handle.write(evil)
                return report

            with unittest.mock.patch.object(extract_module, "_inspect_factory", side_effect=replace_after_first_pass):
                result = extract_tar(source_path, root)
            self.assertEqual(1, result.files_written)
            with open(os.path.join(root, "good"), "rb") as handle:
                self.assertEqual(b"good", handle.read())
            self.assertFalse(os.path.exists(os.path.join(root, "evil")))


class TestLinkExtraction(ExtractionCase):
    pass


def _add_link_extraction_tests() -> None:
    policy = TarPolicy(allow_symlinks=True, allow_hardlinks=True)

    def symlink_created_after_file(self):
        archive = make_tar([file_entry("target", b"data"), sym_entry("link", "target")])
        result, root = self.extract_to_temp(archive, policy=policy)
        self.assertEqual(1, result.links_created)
        self.assertEqual("target", os.readlink(os.path.join(root, "link")))
    TestLinkExtraction.test_symlink_created_after_file = symlink_created_after_file

    def hardlink_created(self):
        archive = make_tar([file_entry("target", b"data"), hard_entry("hard", "target")])
        result, root = self.extract_to_temp(archive, policy=policy)
        self.assertEqual(1, result.links_created)
        first = os.lstat(os.path.join(root, "target"))
        second = os.lstat(os.path.join(root, "hard"))
        self.assertEqual(first.st_ino, second.st_ino)
    TestLinkExtraction.test_hardlink_created = hardlink_created

    def forward_hardlink_created_after_source(self):
        archive = make_tar([hard_entry("hard", "target"), file_entry("target", b"data")])
        result, root = self.extract_to_temp(archive, policy=policy)
        self.assertTrue(os.path.isfile(os.path.join(root, "hard")))
    TestLinkExtraction.test_forward_hardlink_created_after_source = forward_hardlink_created_after_source

    def reverse_hardlink_chain_created_in_dependency_order(self):
        archive = make_tar([
            hard_entry("h1", "h2"),
            hard_entry("h2", "target"),
            file_entry("target", b"chain-data"),
        ])
        self.assertSafe(archive, allow_hardlinks=True)
        result, root = self.extract_to_temp(archive, policy=policy)
        self.assertEqual(2, result.links_created)
        paths = [os.path.join(root, name) for name in ("h1", "h2", "target")]
        inodes = [os.lstat(path).st_ino for path in paths]
        self.assertEqual(inodes[2], inodes[0])
        self.assertEqual(inodes[2], inodes[1])
        for path in paths:
            with open(path, "rb") as handle:
                self.assertEqual(b"chain-data", handle.read())
    TestLinkExtraction.test_reverse_hardlink_chain_created_in_dependency_order = reverse_hardlink_chain_created_in_dependency_order

    def symlink_inside_subdirectory(self):
        archive = make_tar([file_entry("target", b"data"), sym_entry("dir/link", "../target")])
        result, root = self.extract_to_temp(archive, policy=policy)
        self.assertEqual("../target", os.readlink(os.path.join(root, "dir", "link")))
    TestLinkExtraction.test_symlink_inside_subdirectory = symlink_inside_subdirectory

    def strip_symlink_target_recomputed(self):
        archive = make_tar([file_entry("root/target", b"data"), sym_entry("root/dir/link", "../target")])
        result, root = self.extract_to_temp(archive, policy=policy, strip_components=1)
        self.assertEqual("../target", os.readlink(os.path.join(root, "dir", "link")))
    TestLinkExtraction.test_strip_symlink_target_recomputed = strip_symlink_target_recomputed

    def strip_link_target_removed_rejected(self):
        archive = make_tar([file_entry("target", b"data"), sym_entry("root/link", "../target")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, policy=policy, strip_components=1)
            self.assertEqual("PYTARCAGE_EXTRACTION_REFUSED", caught.exception.code)
    TestLinkExtraction.test_strip_link_target_removed_rejected = strip_link_target_removed_rejected

    def malicious_symlink_never_extracted(self):
        archive = make_tar([file_entry("target", b"data"), sym_entry("link", "../target")])
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(TarCageError) as caught:
                extract_tar(archive, root, policy=policy)
            self.assertEqual("PYTARCAGE_EXTRACTION_REFUSED", caught.exception.code)
            self.assertFalse(os.path.exists(os.path.join(root, "link")))
    TestLinkExtraction.test_malicious_symlink_never_extracted = malicious_symlink_never_extracted

    def existing_link_destination_not_replaced(self):
        archive = make_tar([file_entry("target", b"data"), sym_entry("link", "target")])
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "link"), "wb") as handle:
                handle.write(b"old")
            with self.assertRaises(TarCageError):
                extract_tar(archive, root, policy=TarPolicy(allow_symlinks=True, overwrite=True))
            with open(os.path.join(root, "link"), "rb") as handle:
                self.assertEqual(b"old", handle.read())
    TestLinkExtraction.test_existing_link_destination_not_replaced = existing_link_destination_not_replaced


_add_link_extraction_tests()


if __name__ == "__main__":
    unittest.main()

"""Damaged ZIP directories, folder entries and names that cannot be written."""

import io
import os
import struct
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

from pypathcage import ErrorCode, PathCage, PathCageError, inspect_zip, safe_extract_zip, sanitize_filename
from pypathcage.archives import _zip_is_dir


def make_zip(entries):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, body in entries:
            info = zipfile.ZipInfo("placeholder")
            info.filename = name
            archive.writestr(info, body)
    return data.getvalue()


class ZipTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def refuse(self, data, code):
        for action in (lambda: inspect_zip(io.BytesIO(data)), lambda: safe_extract_zip(io.BytesIO(data), self.root)):
            with self.assertRaises(PathCageError) as caught:
                action()
            self.assertEqual(caught.exception.code, code)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_name_that_is_not_utf8(self):
        self.refuse(make_zip([("\u00e9\u00e9.txt", b"x")]).replace("\u00e9\u00e9".encode(), b"\xff\xfe\xff\xfe"), ErrorCode.INVALID_ARCHIVE)

    def test_version_too_new(self):
        data = bytearray(make_zip([("a.txt", b"x")]))
        data[data.index(b"PK\x01\x02") + 6] = 99
        self.refuse(bytes(data), ErrorCode.INVALID_ARCHIVE)

    def test_directory_offset_before_the_start(self):
        data = bytearray(make_zip([("a.txt", b"x")]))
        end = data.rindex(b"PK\x05\x06")
        data[end + 12 : end + 16] = (0xFFFF).to_bytes(4, "little")  # size of the directory
        self.refuse(bytes(data), ErrorCode.INVALID_ARCHIVE)
        path = self.root.parent / (self.root.name + ".zip")
        path.write_bytes(data)
        self.addCleanup(path.unlink)
        with self.assertRaises(PathCageError):
            inspect_zip(path)

    def test_missing_file_is_not_reported_as_a_bad_archive(self):
        with self.assertRaises(FileNotFoundError):
            inspect_zip(self.root / "missing.zip")

    def test_file_used_as_folder_is_found_before_writing(self):
        for names in (("ok.txt", "a", "a/b"), ("ok.txt", "a/b", "a"), ("ok.txt", "a", "a-b", "a/b/c")):
            with self.subTest(names=names):
                self.refuse(make_zip([(name, b"x") for name in names]), ErrorCode.INVALID_ARCHIVE)

    def test_names_that_differ_only_in_case_are_left_to_the_disk(self):
        # A filesystem that knows both cases can store these side by side.
        report = inspect_zip(io.BytesIO(make_zip([("BUILD", b"x"), ("build/x", b"y")])))
        self.assertEqual(report.regular_files, 2)

    def test_nul_in_name(self):
        data = make_zip([("good.txtN/evil", b"x")]).replace(b"good.txtN", b"good.txt\x00")
        self.refuse(data, ErrorCode.NUL_BYTE)

    def test_nul_in_unicode_path_field(self):
        for name, refused in ((b"good.txt\x00/evil", True), ("\u00e9.txt".encode(), False)):
            field = struct.pack("<BL", 1, zlib.crc32(b"plain.txt")) + name
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                info = zipfile.ZipInfo("plain.txt")
                info.extra = struct.pack("<HH", 0x7075, len(field)) + field
                archive.writestr(info, b"x")
            if refused:
                self.refuse(data.getvalue(), ErrorCode.NUL_BYTE)
            else:
                self.assertEqual(inspect_zip(io.BytesIO(data.getvalue())).regular_files, 1)

    def test_repeated_and_backslash_folders(self):
        data = make_zip([("a/", b""), ("a/", b""), ("b\\", b""), ("b\\c.txt", b"x"), ("a-b", b"y"), ("a/d", b"z")])
        report = safe_extract_zip(io.BytesIO(data), self.root)
        self.assertEqual((report.regular_files, report.directories), (3, 3))
        self.assertEqual((self.root / "b" / "c.txt").read_bytes(), b"x")
        self.refuse_in_new_root(make_zip([("a/", b""), ("A/", b"")]))

    def test_backslash_name_with_content_is_still_a_file(self):
        report = safe_extract_zip(io.BytesIO(make_zip([("b\\", b"data")])), self.root)
        self.assertEqual((report.regular_files, report.directories), (1, 0))
        self.assertEqual((self.root / "b").read_bytes(), b"data")

    @unittest.skipIf(os.name == "nt", "Windows decides by the original spelling")
    def test_a_unicode_name_decides_when_the_original_name_ends_in_a_slash(self):
        info = zipfile.ZipInfo("b.txt")
        info.orig_filename = "b/"
        self.assertFalse(_zip_is_dir(info))

    def refuse_in_new_root(self, data):
        with self.assertRaises(PathCageError) as caught:
            inspect_zip(io.BytesIO(data))
        self.assertEqual(caught.exception.code, ErrorCode.DUPLICATE_NAME)


class NameTests(unittest.TestCase):
    def test_lone_surrogate(self):
        self.assertEqual(sanitize_filename("\ud800a.txt"), "_a.txt")
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(PathCageError):
                PathCage(folder).resolve("\ud800x")


class TarSpeedTests(unittest.TestCase):
    def test_tracking_many_files_stays_linear(self):
        from pypathcage.archives import _CreatedOutputs, _track_path

        paths = _CreatedOutputs(Path("/x")).files
        start = time.process_time()
        for number in range(20000):
            _track_path(paths, Path("/x/%d" % (number // 2)))
        self.assertEqual(len(paths), 10000)
        self.assertLess(time.process_time() - start, 3.0)


if __name__ == "__main__":
    unittest.main()

"""Promises made in the README and docstrings, one test per promise."""

from __future__ import annotations

import io
import ntpath
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from pypathcage import (
    ArchiveLimits,
    ErrorCode,
    PathCage,
    PathCageError,
    inspect_tar,
    inspect_zip,
    safe_extract_tar,
    safe_extract_zip,
    sanitize_filename,
)
from pypathcage.core import _tail_for_name_checks

from _helpers import has_symlink_support, make_tar, make_zip

SRC = str(Path(__file__).resolve().parent.parent / "src")
SYMLINKS = has_symlink_support()


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.root = self.base / "root"
        self.root.mkdir()

    def assertCode(self, code, function, *args, **kwargs):
        with self.assertRaises(PathCageError) as ctx:
            function(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)


class CliTests(TempCase):
    def run_cli(self, archive, cwd=None, **env):
        return subprocess.run(
            [sys.executable, "-m", "pypathcage", "inspect", str(archive)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd or self.base),
            env=dict(os.environ, PYTHONPATH=SRC, **env),
        )

    def test_tar_that_contains_a_zip_is_inspected_as_a_tar(self):
        inner = make_zip([("ok.txt", b"ok")])
        entries = [("../../evil.sh", b"x"), ("inner.zip", inner)]
        for name, mode in (("evil.tar", "w"), ("evil.bin", "w"), ("evil.tar.gz", "w:gz")):
            archive = self.base / name
            archive.write_bytes(make_tar(entries, mode=mode))
            result = self.run_cli(archive)
            self.assertEqual(result.returncode, 1, (name, result.stdout))
            self.assertIn(b"traversal", result.stderr)
        good = self.base / "good.tar"
        good.write_bytes(make_tar([("a.txt", b"x"), ("inner.zip", inner)]))
        result = self.run_cli(good)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"kind: tar", result.stdout)
        self.assertIn(b"members: 2", result.stdout)

    def test_zip_with_leading_tar_bytes_is_inspected_as_a_zip(self):
        archive = self.base / "both.zip"
        archive.write_bytes(make_tar([("ok.txt", b"ok")]) + make_zip([("../evil.sh", b"x")]))
        result = self.run_cli(archive)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(b"traversal", result.stderr)

    @unittest.skipUnless(SYMLINKS, "symlinks unsupported")
    def test_inspection_does_not_depend_on_the_working_directory(self):
        work = self.base / "work"
        work.mkdir()
        (work / "data").symlink_to(self.root)
        for name, payload in (("a.zip", make_zip([("data/x", b"x")])), ("a.tar", make_tar([("data/x", b"x")]))):
            archive = self.base / name
            archive.write_bytes(payload)
            result = self.run_cli(archive, cwd=work)
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(os.sep == "/", "POSIX file name bytes only")
    def test_name_that_is_not_utf8_is_printed_escaped(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT, encoding="latin-1") as tf:
            tf.addfile(tarfile.TarInfo("caf\xe9.txt"))
        archive = self.base / "latin1.tar"
        archive.write_bytes(buffer.getvalue())
        result = self.run_cli(archive, PYTHONIOENCODING="utf-8:strict")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"caf\\udce9.txt", result.stdout)


class InspectTests(TempCase):
    @unittest.skipUnless(SYMLINKS, "symlinks unsupported")
    def test_inspect_without_root_ignores_the_working_directory(self):
        (self.base / "data").symlink_to(self.root)
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(str(self.base))
        self.assertEqual(inspect_zip(io.BytesIO(make_zip([("data/x", b"x")]))).member_count, 1)
        tar = make_tar([("data/x", b"x")])
        self.assertEqual(inspect_tar(io.BytesIO(tar)).member_count, 1)
        self.assertCode(ErrorCode.SYMLINK, inspect_tar, io.BytesIO(tar), root=self.base)

    def test_inspect_without_root_still_checks_link_targets(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            info = tarfile.TarInfo("a/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "../../out"
            tf.addfile(info)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        self.assertCode(ErrorCode.TRAVERSAL, inspect_tar, io.BytesIO(buffer.getvalue()), limits=limits)

    def test_zip_member_with_data_but_no_compressed_bytes_is_rejected(self):
        payload = bytearray(make_zip([("bomb", b"0" * 64)], compression=zipfile.ZIP_STORED))
        central = payload.rfind(b"PK\x01\x02")
        payload[central + 20:central + 24] = b"\0\0\0\0"
        for function in (inspect_zip, lambda source: safe_extract_zip(source, self.root)):
            self.assertCode(ErrorCode.INVALID_ARCHIVE, function, io.BytesIO(bytes(payload)))
        self.assertEqual(list(self.root.iterdir()), [])


class ExtractionTests(TempCase):
    def test_a_damaged_zip_member_never_harms_an_existing_file(self):
        keep = self.root / "keep.txt"
        keep.write_text("user data")
        payload = bytearray(make_zip([("keep.txt", b"ABCDEFGH" * 4)], compression=zipfile.ZIP_STORED))
        payload[payload.find(b"ABCDEFGH")] ^= 1
        self.assertCode(ErrorCode.INVALID_ARCHIVE, safe_extract_zip, io.BytesIO(bytes(payload)), self.root)
        self.assertEqual(keep.read_text(), "user data")
        self.assertEqual([p.name for p in self.root.iterdir()], ["keep.txt"])

    def test_a_zip_bomb_is_rejected_before_anything_is_written(self):
        payload = make_zip([("first.txt", b"1"), ("bomb", b"0" * 1_000_000)])
        self.assertCode(ErrorCode.COMPRESSION_RATIO, safe_extract_zip, io.BytesIO(payload), self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "POSIX modes only")
    def test_extracted_files_follow_the_umask(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        for name, extract, payload in (
            ("zip", safe_extract_zip, make_zip([("f", b"x")])),
            ("tar", safe_extract_tar, make_tar([("f", b"x")])),
            ("tgz", safe_extract_tar, make_tar([("f", b"x")], mode="w:gz")),
        ):
            out = self.root / name
            out.mkdir()
            extract(io.BytesIO(payload), out)
            self.assertEqual(oct(stat.S_IMODE((out / "f").stat().st_mode)), oct(0o644), name)
            os.chmod(str(out / "f"), 0o640)
            extract(io.BytesIO(payload), out)
            self.assertEqual(oct(stat.S_IMODE((out / "f").stat().st_mode)), oct(0o640), name)

    def test_names_that_macos_stores_as_one_file_collide(self):
        pairs = [("stra\u00dfe", "STRASSE"), ("\u017f", "s"), ("\u0390", "\u1fd3"), ("\u1fe7", "\u03a5\u0308\u0342")]
        for first, second in pairs:
            for make, inspect in ((make_zip, inspect_zip), (make_tar, inspect_tar)):
                self.assertCode(
                    ErrorCode.DUPLICATE_NAME, inspect, io.BytesIO(make([(first, b""), (second, b"")]))
                )


class CageTests(TempCase):
    def test_assert_contained_follows_the_same_rules_as_resolve(self):
        cage = PathCage(self.root)
        self.assertEqual(cage.assert_contained("a/b"), self.root / "a" / "b")
        self.assertEqual(cage.assert_contained(self.root / "a"), self.root / "a")
        self.assertEqual(cage.assert_contained(self.root), self.root)
        self.assertCode(ErrorCode.NUL_BYTE, cage.assert_contained, str(self.root) + "/a\0b")
        self.assertCode(ErrorCode.WINDOWS_RESERVED_NAME, cage.assert_contained, self.root / "CON")
        self.assertCode(ErrorCode.TRAVERSAL, cage.assert_contained, "../x")
        self.assertCode(ErrorCode.OUTSIDE_ROOT, cage.assert_contained, self.base / "x")

    @unittest.skipUnless(SYMLINKS, "symlinks unsupported")
    def test_no_symlinks_covers_every_way_to_spell_a_path(self):
        (self.root / "a" / "b").mkdir(parents=True)
        (self.root / "link").symlink_to(self.root / "a" / "b", target_is_directory=True)
        cage = PathCage(self.root, allow_absolute=True)
        self.assertCode(ErrorCode.SYMLINK, cage.assert_contained, self.root / "link")
        self.assertCode(ErrorCode.SYMLINK, cage.assert_contained, "link")
        self.assertCode(ErrorCode.SYMLINK, cage.resolve, str(self.root) + "/link/../x")
        self.assertEqual(cage.resolve(str(self.root) + "/a/../x"), self.root / "x")
        loose = PathCage(self.root, no_symlinks=False)
        self.assertEqual(loose.assert_contained(self.root / "link"), self.root / "a" / "b")

    @unittest.skipUnless(os.sep == "/", "POSIX names only")
    def test_the_root_folder_itself_may_have_an_unusual_name(self):
        root = self.base / "my:folder."
        root.mkdir()
        cage = PathCage(root, allow_absolute=True)
        self.assertEqual(cage.resolve(str(root / "a")), root / "a")
        self.assertCode(ErrorCode.WINDOWS_ADS, cage.resolve, str(root / "note:b"))

    def test_windows_absolute_paths_are_checked_after_the_drive(self):
        self.assertEqual(_tail_for_name_checks("C:\\cage\\a", None, ntpath), "cage\\a")
        self.assertEqual(_tail_for_name_checks("C:\\cage\\a", "a", ntpath), "a")
        self.assertEqual(_tail_for_name_checks("\\\\?\\C:\\cage", None, ntpath), "\\\\?\\C:\\cage")
        self.assertEqual(_tail_for_name_checks("\\\\server\\share\\a", None, ntpath), "\\\\server\\share\\a")


class NameTests(TempCase):
    def test_console_device_names_are_reserved(self):
        cage = PathCage(self.root)
        for name in ("CONIN$", "conout$.txt", "CON .txt"):
            self.assertCode(ErrorCode.WINDOWS_RESERVED_NAME, cage.resolve, name)
            self.assertEqual(sanitize_filename(name), "unnamed")

    @unittest.skipUnless(hasattr(ntpath, "isreserved"), "needs Python 3.13")
    def test_reserved_names_agree_with_the_standard_library(self):
        from pypathcage._text import folds_to_reserved_name, is_windows_reserved

        for name in ("CON", "con.txt", "CON .x", "CONIN$", "CONOUT$", "COM1", "COM\u00b9", "LPT9.a.b", "NUL",
                     "COM0", "COM10", "CLOCK$", "a.con", "console"):
            ours = is_windows_reserved(name) or folds_to_reserved_name(name)
            self.assertEqual(ours, ntpath.isreserved(name), name)

    def test_characters_that_normalize_to_a_dot_segment_are_rejected(self):
        cage = PathCage(self.root)
        for name in ("\u2025", "a/\u2025/b", "\ufe52", "\ufe52\ufe52"):
            self.assertCode(ErrorCode.UNICODE_CONFUSABLE, cage.resolve, name)
        self.assertEqual(sanitize_filename("\u2025"), "unnamed")
        self.assertEqual(cage.resolve("wait\u2026 what.txt"), self.root / "wait\u2026 what.txt")

    def test_the_japanese_middle_dot_is_an_ordinary_character(self):
        name = "\u30ec\u30dd\u30fc\u30c8\u30fb\u6700\u7d42.pdf"
        self.assertEqual(PathCage(self.root).resolve(name), self.root / name)
        self.assertEqual(sanitize_filename(name), name)

    def test_look_alikes_and_overrides_are_replaced_one_by_one(self):
        self.assertEqual(sanitize_filename("report\u2215final.pdf"), "report_final.pdf")
        self.assertEqual(sanitize_filename("a\u2066b\u202ac.txt"), "a_b_c.txt")

    def test_replacement_cannot_bring_back_what_was_removed(self):
        for bad in ("/", "\\", "..", ":", "\0", "\n", "\uff0f", "\u202e", 7):
            with self.assertRaises(ValueError, msg=repr(bad)):
                sanitize_filename("a/b", replacement=bad)
        self.assertEqual(sanitize_filename("a/b", replacement=""), "ab")
        self.assertEqual(sanitize_filename("a/b", replacement="--"), "a--b")

    def test_long_names_fit_in_255_bytes(self):
        for source in ("\u65e5" * 120 + ".pdf", "\U0001f600" * 300, "a" + "\u00e9" * 300):
            name = sanitize_filename(source)
            self.assertLessEqual(len(name.encode("utf-8")), 255)
            self.assertGreater(len(name.encode("utf-8")), 250)
            (self.root / name).write_text("x")
        self.assertEqual(sanitize_filename("x" * 300), "x" * 255)
        self.assertEqual(len(sanitize_filename("\u65e5" * 300, max_length=300)), 300)


if __name__ == "__main__":
    unittest.main()

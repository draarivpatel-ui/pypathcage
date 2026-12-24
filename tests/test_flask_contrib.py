"""Tests for the Flask upload helper.

A small stand-in for Flask keeps them free of dependencies. The last test uses
the real one when it is installed.
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import tarfile
import types
import unittest
from unittest import mock

from _helpers import make_tar, make_zip, temp_root
from pypathcage import ArchiveLimits, ErrorCode, PathCageError
from pypathcage.contrib.flask import LIMITS_KEY, extract_request_archive

_HAS_FLASK = importlib.util.find_spec("flask") is not None
FILES = [("docs/a.txt", b"alpha"), ("b.txt", b"beta")]


class Upload:
    """The parts of werkzeug's FileStorage that the helper uses."""

    def __init__(self, data, filename):
        self.stream = io.BytesIO(data)
        self.filename = filename
        self.saved_to = None

    def save(self, path):
        self.saved_to = path
        with open(path, "wb") as target:
            shutil.copyfileobj(self.stream, target)


def fake_flask(files, config=None):
    module = types.ModuleType("flask")
    module.request = types.SimpleNamespace(files=files)
    module.current_app = types.SimpleNamespace(config=config or {})
    return mock.patch.dict("sys.modules", {"flask": module})


class FlaskContribTests(unittest.TestCase):
    def extract(self, data, filename, root, config=None):
        upload = Upload(data, filename)
        with fake_flask({"bundle": upload}, config):
            try:
                return extract_request_archive("bundle", root)
            finally:
                # The upload was staged outside the destination and is gone again.
                self.assertFalse(os.path.exists(upload.saved_to))
                self.assertNotIn(os.path.realpath(root), os.path.realpath(upload.saved_to))

    def assert_rejected(self, data, filename, code, config=None):
        with temp_root() as root:
            with self.assertRaises(PathCageError) as caught:
                self.extract(data, filename, root, config)
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(list(root.iterdir()), [])

    def test_content_selects_the_extractor(self):
        uploads = [(make_zip(FILES), "zip", ".zip")] + [
            (make_tar(FILES, mode=mode), "tar", suffix)
            for mode, suffix in (("w", ".tar"), ("w:gz", ".tar.gz"), ("w:bz2", ".tbz2"), ("w:xz", ".TXZ"))
        ]
        for data, kind, suffix in uploads:
            for filename in ("bundle" + suffix, "bundle", "bundle.bin", "", None):
                with self.subTest(suffix=suffix, filename=filename), temp_root() as root:
                    report = self.extract(data, filename, root)
                    self.assertEqual((report.kind, report.regular_files), (kind, 2))
                    self.assertEqual((root / "docs" / "a.txt").read_bytes(), b"alpha")

    def test_filename_that_promises_the_other_kind_is_rejected(self):
        self.assert_rejected(make_zip(FILES), "bundle.tar.gz", ErrorCode.INVALID_ARCHIVE)
        self.assert_rejected(make_tar(FILES), "bundle.zip", ErrorCode.INVALID_ARCHIVE)

    def test_filename_is_never_used_as_a_path(self):
        for filename in ("../../evil.zip", "/etc/evil.zip", "C:\\evil.zip", "a\x00.zip", "x" * 5000 + ".zip"):
            with self.subTest(filename=filename[:20]), temp_root() as root:
                self.extract(make_zip(FILES), filename, root)
                self.assertEqual(sorted(path.name for path in root.iterdir()), ["b.txt", "docs"])

    def test_hostile_members_are_rejected(self):
        for entries, code in (
            ([("../evil.txt", b"x")], ErrorCode.TRAVERSAL),
            ([("/etc/evil.txt", b"x")], ErrorCode.ABSOLUTE_PATH),
            ([("Read.txt", b"x"), ("read.txt", b"y")], ErrorCode.DUPLICATE_NAME),
        ):
            for data, filename in (
                (make_zip(entries), "a.zip"), (make_tar(entries), "a.tar"), (make_tar(entries, mode="w:gz"), "a.tgz")
            ):
                with self.subTest(code=code, filename=filename):
                    self.assert_rejected(data, filename, code)

    def test_tar_link_is_rejected(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            link = tarfile.TarInfo("link")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(link)
        self.assert_rejected(buffer.getvalue(), "a.tar", ErrorCode.SYMLINK)

    def test_limits_come_from_the_app_config(self):
        config = {LIMITS_KEY: ArchiveLimits(max_files=1)}
        self.assert_rejected(make_zip(FILES), "a.zip", ErrorCode.FILE_COUNT, config)
        self.assert_rejected(make_tar(FILES), "a.tar", ErrorCode.FILE_COUNT, config)
        with temp_root() as root, self.assertRaises(TypeError):
            with fake_flask({"bundle": Upload(make_zip(FILES), "a.zip")}, {LIMITS_KEY: {"max_files": 1}}):
                extract_request_archive("bundle", root)

    def test_upload_that_is_no_archive_is_rejected(self):
        for data in (b"", b"GIF89a" + b"\0" * 600, b"\0" * 1024, b"PK"):
            for filename in ("a.zip", "a.tar", "a"):
                with self.subTest(data=data[:6], filename=filename):
                    self.assert_rejected(data, filename, ErrorCode.INVALID_ARCHIVE)

    def test_missing_field_is_rejected(self):
        with temp_root() as root, fake_flask({}):
            with self.assertRaises(PathCageError) as caught:
                extract_request_archive("bundle", root)
        self.assertEqual(caught.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_flask_is_needed_only_for_the_call(self):
        with mock.patch.dict("sys.modules", {"flask": None}), self.assertRaises(ImportError):
            extract_request_archive("bundle", ".")

    @unittest.skipUnless(_HAS_FLASK, "flask is not installed")
    def test_real_flask_request(self):
        from flask import Flask

        app = Flask(__name__)
        with temp_root() as root:
            @app.post("/upload")
            def upload():
                try:
                    return extract_request_archive("bundle", root).as_dict()
                except PathCageError as exc:
                    return {"code": exc.code.value}, 400

            client = app.test_client()
            # More than 500 KB, so werkzeug writes the upload to a file of its own.
            large = make_zip(FILES + [("big.bin", os.urandom(700_000))])
            for data, filename, status in (
                (large, "a.zip", 200), (make_tar([("c.txt", b"x")]), "a.tar", 200), (make_zip([("../x", b"x")]), "a.zip", 400)
            ):
                response = client.post("/upload", data={"bundle": (io.BytesIO(data), filename)})
                self.assertEqual(response.status_code, status, response.json)
            self.assertEqual(client.post("/upload").json, {"code": "invalid_archive"})
            self.assertEqual((root / "big.bin").stat().st_size, 700_000)


if __name__ == "__main__":
    unittest.main()

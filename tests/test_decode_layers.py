"""Percent-encoded layered input tests: archive members and opt-in path resolution."""
from __future__ import annotations

import io
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pypathcage import PathCage, PathCageError, inspect_zip, resolve_safe_path, safe_extract_zip


def zip_bytes(names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in names:
            zf.writestr(name, "data")
    return buffer.getvalue()


class ArchiveDecodeTest(unittest.TestCase):
    def check_rejected(self, name):
        data = zip_bytes([name])
        with self.assertRaises(PathCageError) as caught:
            inspect_zip(io.BytesIO(data))
        self.assertEqual(caught.exception.code, "encoded_traversal", name)

    def test_encoded_traversal_rejected(self):
        self.check_rejected("%2e%2e%2fescape.txt")

    def test_double_encoded_traversal_rejected(self):
        self.check_rejected("%252e%252e%252fescape.txt")

    def test_encoded_backslash_rejected(self):
        self.check_rejected("dir%5cfile.txt")

    def test_encoded_separator_absolute_rejected(self):
        self.check_rejected("%2fetc%2fpasswd")

    def test_encoded_device_name_rejected(self):
        self.check_rejected("%63%4f%4e.txt")

    def test_encoded_ads_rejected(self):
        self.check_rejected("file.txt%3astream")

    def test_encoded_drive_rejected(self):
        self.check_rejected("%43%3a%5cwindows%5csystem32")

    def test_invalid_utf8_escape_rejected(self):
        self.check_rejected("file%ff%fe.txt")

    def test_never_terminating_layers_rejected(self):
        name = "%25" * 10 + "2e"
        self.check_rejected(name)

    def test_encoded_look_alikes_rejected(self):
        for text in (
            "\uff0e\uff0e\uff0f",
            "\uff0e\uff0e\uff3c",
            "\u2215",
            "\u2044",
            "\u2024\u2024",
            "\uff1a",
            "\ufe68",
            "\ufe55",
            "\u202a",
            "\u202e",
            "\u2066",
            "\uff23\uff2f\uff2e.txt",
        ):
            once = "".join("%{0:02x}".format(byte) for byte in text.encode("utf-8"))
            for name in (once, "docs/" + once + "/escape.txt", once.replace("%", "%25")):
                with self.subTest(name=name):
                    self.check_rejected(name)

    def test_ordinary_percent_names_pass(self):
        for name in (
            "100% legit.txt", "50%off.txt", "coupon%20code.txt", "plain.txt", "100%25.txt",
            "%2e%2enotes.txt", "%E0%AA%97%E0%AB%81%E0%AA%9C.txt", "a%2Fb.txt",
        ):
            data = zip_bytes([name])
            report = inspect_zip(io.BytesIO(data))
            self.assertIsNotNone(report, name)

    def test_space_decoding_passes(self):
        # %20 decodes to a space, which is not hostile inside a name
        data = zip_bytes(["my%20file.txt"])
        self.assertIsNotNone(inspect_zip(io.BytesIO(data)))


class PathDecodeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_decode_check_opt_in_rejects_encoded_traversal(self):
        with self.assertRaises(PathCageError) as caught:
            resolve_safe_path(self.root, "%2e%2e%2fescape.txt", decode_check=True)
        self.assertEqual(caught.exception.code, "encoded_traversal")

    def test_decode_check_default_off_passes_literal(self):
        # without the option the percent form is a literal (and harmless) name
        result = resolve_safe_path(self.root, "%2e%2e%2fescape.txt")
        self.assertTrue(str(result).endswith("%2e%2e%2fescape.txt"))

    def test_decode_check_double_layer(self):
        with self.assertRaises(PathCageError):
            resolve_safe_path(self.root, "%252e%252e%252fescape.txt", decode_check=True)

    def test_decode_check_ordinary_name_passes(self):
        result = resolve_safe_path(self.root, "ordinary%20name.txt", decode_check=True)
        self.assertTrue(str(result).endswith("ordinary%20name.txt"))


if __name__ == "__main__":
    unittest.main()

"""Tests for the optional Django SafeStorage adapter.

Django is not a test dependency.  The adapter is exercised through a tiny
in-memory storage fake so these tests also run when Django is unavailable.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pypathcage import ErrorCode, PathCageError
from pypathcage.contrib.django import (
    SafeStorage,
    SafeStorageMixin,
    sanitize_storage_name,
)


class RecordingStorage:
    def __init__(self) -> None:
        self.calls: List[Tuple[str, Any, Optional[int]]] = []

    def save(self, name: str, content: Any, max_length: Optional[int] = None) -> str:
        self.calls.append((name, content, max_length))
        return name


class FakeSafeStorage(SafeStorageMixin, RecordingStorage):
    pass


class SanitizeStorageNameTests(unittest.TestCase):
    def test_plain_name_unchanged(self):
        self.assertEqual(sanitize_storage_name("report.txt"), "report.txt")

    def test_forward_separator_replaced(self):
        result = sanitize_storage_name("uploads/report.txt")
        self.assertNotIn("/", result)

    def test_backslash_separator_replaced(self):
        result = sanitize_storage_name("uploads\\report.txt")
        self.assertNotIn("\\", result)

    def test_reserved_device_name_replaced(self):
        self.assertEqual(sanitize_storage_name("CON.txt"), "unnamed")

    def test_reserved_name_with_extension_replaced(self):
        self.assertNotEqual(sanitize_storage_name("LPT9.log"), "LPT9.log")

    def test_ads_colon_replaced(self):
        self.assertNotIn(":", sanitize_storage_name("report.txt:hidden"))

    def test_control_characters_replaced(self):
        result = sanitize_storage_name("a\nb\x00c")
        self.assertNotIn("\n", result)
        self.assertNotIn("\x00", result)

    def test_traversal_rejected(self):
        for name in ("../evil", "a/../../evil", "..\\evil", ".."):
            with self.subTest(name=name):
                with self.assertRaises(PathCageError) as ctx:
                    sanitize_storage_name(name)
                self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)

    def test_absolute_path_rejected(self):
        for name in ("/etc/passwd", "\\etc\\passwd"):
            with self.subTest(name=name):
                with self.assertRaises(PathCageError) as ctx:
                    sanitize_storage_name(name)
                self.assertEqual(ctx.exception.code, ErrorCode.ABSOLUTE_PATH)

    def test_drive_path_rejected(self):
        with self.assertRaises(PathCageError) as ctx:
            sanitize_storage_name("C:\\evil.txt")
        self.assertEqual(ctx.exception.code, ErrorCode.WINDOWS_DRIVE)

    def test_unc_path_rejected(self):
        with self.assertRaises(PathCageError) as ctx:
            sanitize_storage_name("\\\\server\\share\\evil.txt")
        self.assertEqual(ctx.exception.code, ErrorCode.WINDOWS_UNC)

    def test_non_string_rejected(self):
        with self.assertRaises(PathCageError):
            sanitize_storage_name(123)  # type: ignore[arg-type]


class SafeStorageSaveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.storage = FakeSafeStorage()

    def test_sanitized_name_is_delegated(self):
        result = self.storage.save("uploads/report.txt", b"contents")
        self.assertEqual(result, "uploads_report.txt")
        self.assertEqual(self.storage.calls, [("uploads_report.txt", b"contents", None)])

    def test_reserved_name_is_delegated_as_unnamed(self):
        result = self.storage.save("CON.txt", b"contents")
        self.assertEqual(result, "unnamed")

    def test_max_length_is_forwarded(self):
        self.storage.save("report.txt", b"contents", max_length=6)
        self.assertEqual(self.storage.calls[0][0], "report.txt")
        self.assertEqual(self.storage.calls[0][2], 6)

    def test_content_is_not_modified(self):
        content = object()
        self.storage.save("report.txt", content)
        self.assertIs(self.storage.calls[0][1], content)

    def test_traversal_never_reaches_parent(self):
        with self.assertRaises(PathCageError):
            self.storage.save("../evil.txt", b"contents")
        self.assertEqual(self.storage.calls, [])

    def test_absolute_path_never_reaches_parent(self):
        with self.assertRaises(PathCageError):
            self.storage.save("/etc/passwd", b"contents")
        self.assertEqual(self.storage.calls, [])

    def test_safe_storage_is_a_mixin(self):
        self.assertTrue(issubclass(SafeStorage, SafeStorageMixin))

    def test_adapter_import_does_not_require_django_at_call_time(self):
        self.assertIsNotNone(SafeStorage)


if __name__ == "__main__":
    unittest.main()

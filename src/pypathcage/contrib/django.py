"""Django storage adapter.

``SafeStorage`` sanitizes and validates storage names before handing them to
Django's storage backend.  Django itself is optional: it is imported here only
when the adapter module is loaded, and the package still imports when Django is
not installed so the sanitization logic can be reused or tested with a small
fake storage.
"""

from __future__ import annotations

import os
import re
from typing import Any, Optional

from .._text import split_components
from ..core import sanitize_filename
from ..errors import ErrorCode, PathCageError

try:
    from django.core.files.storage import FileSystemStorage
except ImportError:  # pragma: no cover - exercised when Django is absent
    FileSystemStorage = None  # type: ignore[assignment,misc]

try:
    from django.core.exceptions import SuspiciousFileOperation
except ImportError:  # pragma: no cover - exercised when Django is absent

    class SuspiciousFileOperation(ValueError):
        """Fallback used when Django is not installed."""


_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_UNC_RE = re.compile(r"^[\\/]{2}")
_ROOTED_RE = re.compile(r"^[\\/]")


class SafeStorageError(PathCageError, SuspiciousFileOperation):
    """A rejected storage name that is also a Django file operation error."""


def sanitize_storage_name(name: str) -> str:
    """Return a single safe filename component for a storage ``save`` call.

    Navigation components are rejected instead of silently repaired so a
    caller cannot mistake a traversal attempt for a harmless rename.  Other
    hostile constructs, including separators, reserved device names, control
    characters and Unicode look alikes, are handled by
    :func:`pypathcage.sanitize_filename`.
    """
    if not isinstance(name, str):
        return sanitize_filename(name)

    if _UNC_RE.match(name):
        raise SafeStorageError(ErrorCode.WINDOWS_UNC, "storage name must not use a UNC path", name)
    if _DRIVE_RE.match(name):
        raise SafeStorageError(ErrorCode.WINDOWS_DRIVE, "storage name must not contain a drive", name)
    if _ROOTED_RE.match(name) or os.path.isabs(name):
        raise SafeStorageError(ErrorCode.ABSOLUTE_PATH, "storage name must be relative", name)
    if any(part == ".." for part in split_components(name)):
        raise SafeStorageError(ErrorCode.TRAVERSAL, "storage name must not traverse", name)

    return sanitize_filename(name)


class SafeStorageMixin:
    """Mixin that sanitizes names before delegating to the next ``save``."""

    def save(
        self,
        name: str,
        content: Any,
        max_length: Optional[int] = None,
    ) -> str:
        safe_name = sanitize_storage_name(name)
        try:
            parent_save = super().save
        except AttributeError as exc:  # pragma: no cover - no backend available
            raise ImportError(
                "SafeStorage requires Django (or another storage base class) to be installed"
            ) from exc
        return parent_save(safe_name, content, max_length=max_length)


_StorageBase = FileSystemStorage if FileSystemStorage is not None else object


class SafeStorage(SafeStorageMixin, _StorageBase):
    """Django ``FileSystemStorage`` that only receives sanitized names."""


__all__ = [
    "FileSystemStorage",
    "SafeStorage",
    "SafeStorageError",
    "SafeStorageMixin",
    "SuspiciousFileOperation",
    "sanitize_storage_name",
]

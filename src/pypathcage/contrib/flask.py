"""Flask helper that extracts an uploaded archive safely."""

from __future__ import annotations

import os
import tarfile
import tempfile
from pathlib import Path
from typing import Optional

from ..archives import (
    DEFAULT_LIMITS,
    ArchiveLimits,
    ArchiveReport,
    PathLike,
    _looks_like_plain_tar_header,
    _tar_compression_type,
    safe_extract_tar,
    safe_extract_zip,
)
from ..errors import ErrorCode, PathCageError

__all__ = ["LIMITS_KEY", "extract_request_archive"]

LIMITS_KEY = "PYPATHCAGE_ARCHIVE_LIMITS"

_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
_TAR_SUFFIXES = (".tar", ".tgz", ".tbz", ".tbz2", ".txz", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.lzma")


def _kind_from_content(path: Path) -> Optional[str]:
    with open(path, "rb") as stream:
        prefix = stream.read(tarfile.BLOCKSIZE)
    if prefix.startswith(_ZIP_MAGIC):
        return "zip"
    if _tar_compression_type(prefix) is not None or _looks_like_plain_tar_header(prefix):
        return "tar"
    return None


def _kind_from_filename(filename: Optional[str]) -> Optional[str]:
    name = (filename or "").lower()
    if name.endswith(".zip"):
        return "zip"
    return "tar" if name.endswith(_TAR_SUFFIXES) else None


def extract_request_archive(field_name: str, destination: PathLike) -> ArchiveReport:
    """Extract the archive uploaded as ``field_name`` into ``destination``.

    The content decides between ZIP and TAR. The filename comes from the
    client, so it is only compared with the content: an upload whose name
    promises the other kind is rejected. It is never used as a path.

    Limits are the ``ArchiveLimits`` in ``app.config["PYPATHCAGE_ARCHIVE_LIMITS"]``,
    or ``DEFAULT_LIMITS``. Every rejection raises :class:`PathCageError`.
    """
    # Imported here so that the module loads without Flask.
    from flask import current_app, request

    limits = current_app.config.get(LIMITS_KEY, DEFAULT_LIMITS)
    if not isinstance(limits, ArchiveLimits):
        raise TypeError("{0} must be an ArchiveLimits object".format(LIMITS_KEY))
    upload = request.files.get(field_name)
    if upload is None:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "request has no uploaded file in this field", field_name)
    with tempfile.TemporaryDirectory(prefix="pypathcage-") as directory:
        # A real file can seek on every Python version. The spooled upload
        # stream cannot say that it can before Python 3.11.
        staged = Path(directory) / "upload"
        upload.save(os.fspath(staged))
        kind = _kind_from_content(staged)
        if kind is None:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "upload is not a ZIP or TAR archive")
        if _kind_from_filename(upload.filename) not in (None, kind):
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "upload content does not match its filename", kind)
        extract = safe_extract_zip if kind == "zip" else safe_extract_tar
        return extract(staged, destination, limits=limits)

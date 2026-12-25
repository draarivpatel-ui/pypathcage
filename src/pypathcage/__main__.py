"""Command line entry point: ``python3 -m pypathcage inspect <archive>``."""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import tarfile
import zipfile
from typing import List, Optional

from .archives import (
    ArchiveLimits,
    ArchiveReport,
    _looks_like_plain_tar_header,
    _tar_compression_type,
    inspect_tar,
    inspect_zip,
)
from .errors import PathCageError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m pypathcage",
        description="Inspect ZIP/TAR archives for traversal and bomb risks.",
    )
    sub = parser.add_subparsers(dest="command")
    inspect = sub.add_parser("inspect", help="inspect archives without extracting them")
    inspect.add_argument(
        "archive", help="archive file, directory or quoted glob (bulk output is JSON Lines)"
    )
    inspect.add_argument("--json", action="store_true", help="emit the report as JSON")
    inspect.add_argument(
        "--max-files", type=int, default=10_000, help="maximum member count"
    )
    inspect.add_argument(
        "--max-file-bytes", type=int, default=100 * 1024 * 1024, help="maximum bytes per member"
    )
    inspect.add_argument(
        "--max-total-bytes", type=int, default=512 * 1024 * 1024, help="maximum total uncompressed bytes"
    )
    inspect.add_argument(
        "--max-ratio", type=float, default=200.0, help="maximum compression ratio per member"
    )
    return parser


def _is_zip(path: str) -> bool:
    """Decide the format the way an extractor would.

    ``zipfile.is_zipfile`` looks for a ZIP trailer near the end of the file, so
    it also accepts a TAR whose last member is a ZIP.  Leading TAR bytes win
    unless the file is named ``.zip``.
    """
    if not zipfile.is_zipfile(path):
        return False
    if path.lower().endswith(".zip"):
        return True
    with open(path, "rb") as handle:
        prefix = handle.read(tarfile.BLOCKSIZE)
    return not _looks_like_plain_tar_header(prefix) and _tar_compression_type(prefix) is None


def _printable(name: str, encoding: Optional[str] = None) -> str:
    """Escape invalid archive text and characters the output cannot display."""
    try:
        return name.encode(encoding or "utf-8", "backslashreplace").decode(encoding or "utf-8")
    except (LookupError, UnicodeError):
        # The stream names a codec that Python does not have or that is not for text.
        return name.encode("utf-8", "backslashreplace").decode("utf-8")


def _bulk_paths(path: str) -> Optional[List[str]]:
    """Prefer literal paths, even when their names contain glob characters."""
    if os.path.isdir(path):
        with os.scandir(path) as entries:
            return sorted(entry.path for entry in entries if entry.is_file(follow_symlinks=False))
    if glob.escape(path) != path and not os.path.lexists(path):
        return sorted(
            name for name in glob.iglob(path)
            if not os.path.islink(name) and os.path.isfile(name)
        )
    return None


def _inspect(path: str, limits: ArchiveLimits) -> ArchiveReport:
    inspect = inspect_zip if _is_zip(path) else inspect_tar
    return inspect(path, limits=limits)


def _inspect_many(paths: List[str], limits: ArchiveLimits) -> int:
    if not paths:
        print("error [invalid_archive]: no files matched", file=sys.stderr)
        return 1

    status = 0
    for path in paths:
        try:
            report = _inspect(path, limits)
        except PathCageError as exc:
            row = {"path": path, "error": exc.code.value, "message": str(exc)}
            status = 1
        except (OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
            row = {"path": path, "error": "invalid_archive", "message": str(exc)}
            status = 1
        else:
            row = {"path": path, "report": report.as_dict()}
        print(json.dumps(row, sort_keys=True))
    return status


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command != "inspect":
        parser.print_help()
        return 2

    try:
        limits = ArchiveLimits(
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_compression_ratio=args.max_ratio,
        )
        paths = _bulk_paths(args.archive)
        if paths is not None:
            return _inspect_many(paths, limits)
        report = _inspect(args.archive, limits)
    except PathCageError as exc:
        print("error [{0}]: {1}".format(exc.code.value, _printable(str(exc))), file=sys.stderr)
        return 1
    except ValueError as exc:
        # ArchiveLimits rejects negative and non-finite values; argparse has
        # already validated the types, so this is a usage error, not a crash.
        print("error [usage]: {0}".format(exc), file=sys.stderr)
        return 2
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print("error [invalid_archive]: {0}".format(exc), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.as_dict(), sort_keys=True))
    else:
        print("kind: {0}".format(report.kind))
        print("members: {0}".format(report.member_count))
        print("regular files: {0}".format(report.regular_files))
        print("directories: {0}".format(report.directories))
        print("links: {0}".format(report.links))
        print("uncompressed bytes: {0}".format(report.total_uncompressed))
        for name in report.names:
            print("  {0}".format(_printable(name, getattr(sys.stdout, "encoding", None))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

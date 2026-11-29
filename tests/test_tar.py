"""Tests for TAR inspection and safe extraction, including CVE-2007-4559 vectors."""

from __future__ import annotations

import bz2
import errno
import gzip
import io
import lzma
import os
import random
import struct
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from fractions import Fraction
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pypathcage.archives as archive_impl
from pypathcage import (
    ArchiveLimits,
    ErrorCode,
    PathCageError,
    inspect_tar,
    safe_extract_tar,
)

from _helpers import has_symlink_support, make_tar


class NonSeekableBytesIO(io.BytesIO):
    def seekable(self) -> bool:
        return False

    def seek(self, *args):
        raise io.UnsupportedOperation("seek")


def _tar_with_member(member: tarfile.TarInfo, data: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        tf.addfile(member, io.BytesIO(data) if member.size else None)
    return buffer.getvalue()


class TarInspectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_inspect_simple_tar(self):
        data = make_tar([("a.txt", b"hello")])
        report = inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(report.kind, "tar")
        self.assertEqual(report.member_count, 1)
        self.assertEqual(report.regular_files, 1)

    def test_inspect_from_path(self):
        path = self.root / "a.tar"
        path.write_bytes(make_tar([("a.txt", b"x")]))
        report = inspect_tar(path, root=self.root)
        self.assertEqual(report.member_count, 1)

    def test_inspect_from_tarfile_rejects_unguarded_handle(self):
        buffer = io.BytesIO(make_tar([("a.txt", b"x")]))
        with tarfile.open(fileobj=buffer, mode="r:") as tf:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(tf, root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_inspect_gzip_tar(self):
        data = make_tar([("a.txt", b"x")], mode="w:gz")
        report = inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(report.regular_files, 1)

    def test_inspect_gzip_tar_compression_ratio_enforced(self):
        payload = b"0" * 200000
        data = make_tar([("zeros.txt", payload)], mode="w:gz")
        self.assertGreater(len(payload) / len(data), 2.0)
        limits = ArchiveLimits(max_compression_ratio=2.0, max_file_bytes=300000, max_total_bytes=300000)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)


    def test_external_compressed_stream_tarfile_fails_closed(self):
        data = make_tar([("a.txt", b"x")], mode="w:gz")
        stream = NonSeekableBytesIO(data)
        with tarfile.open(fileobj=stream, mode="r|gz") as tf:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(tf, root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_direct_nonseekable_compressed_stream_fails_closed(self):
        data = make_tar([("a.txt", b"x")], mode="w:gz")
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(NonSeekableBytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)

    def test_plain_uncompressed_stream_tarfile_is_rejected_when_unguarded(self):
        data = make_tar([("a.txt", b"x")])
        stream = io.BytesIO(data)
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(tf, root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_ratio_rejects_before_member_decompression(self):
        member = tarfile.TarInfo("zeros.txt")
        member.size = 200000
        incomplete = member.tobuf() + (b"0" * 512) + (b"\0" * 1024)
        data = gzip.compress(incomplete)
        self.assertGreater(member.size / len(data), 2.0)
        limits = ArchiveLimits(max_compression_ratio=2.0, max_file_bytes=300000, max_total_bytes=300000)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)

    def test_inspect_tar_slip(self):
        data = make_tar([("../evil.txt", b"x")])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)

    def test_inspect_deep_tar_slip(self):
        data = make_tar([("a/b/../../../evil.txt", b"x")])
        with self.assertRaises(PathCageError):
            inspect_tar(io.BytesIO(data), root=self.root)

    def test_inspect_absolute_path(self):
        data = make_tar([("/etc/passwd", b"x")])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.ABSOLUTE_PATH)

    def test_inspect_nul_name(self):
        pax_data = _pax_record("path", "a\x00b.txt").encode()
        pax = tarfile.TarInfo("pax")
        pax.type = tarfile.XHDTYPE
        pax.size = len(pax_data)
        member = tarfile.TarInfo("ab.txt")
        member.size = 1
        data = (
            pax.tobuf() + pax_data + _tar_padding(pax_data)
            + member.tobuf() + b"x" + _tar_padding(b"x") + b"\0" * 1024
        )
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.NUL_BYTE)

    def test_inspect_reserved_name(self):
        data = make_tar([("CON.txt", b"x")])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.WINDOWS_RESERVED_NAME)

    def test_inspect_case_collision(self):
        data = make_tar([("File.txt", b"x"), ("file.TXT", b"y")])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.DUPLICATE_NAME)

    def test_inspect_file_count_limit(self):
        data = make_tar([("a", b"x"), ("b", b"y")])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=ArchiveLimits(max_files=1))
        self.assertEqual(ctx.exception.code, ErrorCode.FILE_COUNT)

    def test_inspect_single_file_limit(self):
        data = make_tar([("a", b"x" * 100)])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=ArchiveLimits(max_file_bytes=10))
        self.assertEqual(ctx.exception.code, ErrorCode.FILE_TOO_LARGE)

    def test_inspect_total_limit(self):
        data = make_tar([("a", b"x" * 60), ("b", b"y" * 60)])
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=ArchiveLimits(max_total_bytes=100))
        self.assertEqual(ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)

    def test_inspect_symlink_rejected_by_default(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "target.txt"
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.SYMLINK)

    def test_inspect_hardlink_rejected_by_default(self):
        member = tarfile.TarInfo("hard")
        member.type = tarfile.LNKTYPE
        member.linkname = "target.txt"
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.SYMLINK)

    def test_inspect_escaping_symlink_rejected(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "../../etc/passwd"
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError):
            inspect_tar(io.BytesIO(data), root=self.root)

    def test_inspect_fifo_rejected(self):
        member = tarfile.TarInfo("pipe")
        member.type = tarfile.FIFOTYPE
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.UNSUPPORTED_MEMBER)

    def test_inspect_chr_device_rejected(self):
        member = tarfile.TarInfo("chr")
        member.type = tarfile.CHRTYPE
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.UNSUPPORTED_MEMBER)

    def test_inspect_blk_device_rejected(self):
        member = tarfile.TarInfo("blk")
        member.type = tarfile.BLKTYPE
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError):
            inspect_tar(io.BytesIO(data), root=self.root)

    def test_inspect_links_allowed_when_opted_in(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "target.txt"
        data = _tar_with_member(member)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        report = inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(report.links, 1)

    def test_as_dict(self):
        report = inspect_tar(io.BytesIO(make_tar([("a", b"x")])), root=self.root)
        self.assertEqual(report.as_dict()["member_count"], 1)


class TarExtractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_extract_simple_file(self):
        data = make_tar([("a.txt", b"hello")])
        report = safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual(report.member_count, 1)
        self.assertEqual((self.root / "a.txt").read_bytes(), b"hello")

    def test_extract_nested_file(self):
        data = make_tar([("sub/dir/a.txt", b"hello")])
        safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual((self.root / "sub" / "dir" / "a.txt").read_bytes(), b"hello")

    def test_extract_directory_entry(self):
        member = tarfile.TarInfo("dir")
        member.type = tarfile.DIRTYPE
        data = _tar_with_member(member)
        safe_extract_tar(io.BytesIO(data), self.root)
        self.assertTrue((self.root / "dir").is_dir())

    def test_extract_from_path(self):
        path = self.root.parent / "a.tar"
        path.write_bytes(make_tar([("a.txt", b"x")]))
        safe_extract_tar(path, self.root)
        self.assertEqual((self.root / "a.txt").read_bytes(), b"x")

    def test_extract_from_tarfile_rejects_unguarded_handle(self):
        buffer = io.BytesIO(make_tar([("a.txt", b"x")]))
        with tarfile.open(fileobj=buffer, mode="r:") as tf:
            with self.assertRaises(PathCageError) as ctx:
                safe_extract_tar(tf, self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertFalse((self.root / "a.txt").exists())

    def test_extract_tar_slip_blocked(self):
        data = make_tar([("../evil.txt", b"x")])
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)
        self.assertFalse((self.root.parent / "evil.txt").exists())

    def test_extract_absolute_blocked(self):
        data = make_tar([("/tmp/evil.txt", b"x")])
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)

    def test_extract_case_collision_blocked(self):
        data = make_tar([("A.txt", b"x"), ("a.txt", b"y")])
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)

    def test_extract_symlink_rejected_by_default(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "target"
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.SYMLINK)

    def test_extract_hardlink_rejected_by_default(self):
        member = tarfile.TarInfo("hard")
        member.type = tarfile.LNKTYPE
        member.linkname = "target"
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)

    def test_extract_escaping_symlink_rejected(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "../../etc/passwd"
        data = _tar_with_member(member)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root, limits=limits)

    def test_extract_absolute_symlink_target_rejected(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "/etc/passwd"
        data = _tar_with_member(member)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root, limits=limits)

    def test_extract_fifo_rejected(self):
        member = tarfile.TarInfo("pipe")
        member.type = tarfile.FIFOTYPE
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)

    def test_extract_device_rejected(self):
        member = tarfile.TarInfo("dev")
        member.type = tarfile.CHRTYPE
        data = _tar_with_member(member)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root)

    def test_extract_single_file_limit_streamed(self):
        data = make_tar([("a", b"x" * 1000)])
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(data), self.root, limits=ArchiveLimits(max_file_bytes=10))
        self.assertEqual(ctx.exception.code, ErrorCode.FILE_TOO_LARGE)

    def test_extract_total_limit_streamed(self):
        data = make_tar([("a", b"x" * 60), ("b", b"y" * 60)])
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(data), self.root, limits=ArchiveLimits(max_total_bytes=100))
        self.assertEqual(ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)

    def test_extract_gzip_tar_compression_ratio_enforced(self):
        payload = b"0" * 200000
        data = make_tar([("zeros.txt", payload)], mode="w:gz")
        self.assertGreater(len(payload) / len(data), 2.0)
        limits = ArchiveLimits(max_compression_ratio=2.0, max_file_bytes=300000, max_total_bytes=300000)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(data), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)
        self.assertFalse((self.root / "zeros.txt").exists())

    def test_extract_empty_archive(self):
        data = make_tar([])
        report = safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual(report.member_count, 0)

    def test_extract_missing_destination_raises(self):
        data = make_tar([("a", b"x")])
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(data), self.root / "missing")

    def test_extract_large_binary_roundtrip(self):
        payload = bytes(range(256)) * 100
        data = make_tar([("blob.bin", payload)])
        safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual((self.root / "blob.bin").read_bytes(), payload)

    def test_extract_multiple_files(self):
        data = make_tar([("a", b"a"), ("b", b"b"), ("c", b"c")])
        report = safe_extract_tar(io.BytesIO(data), self.root)
        self.assertEqual(report.regular_files, 3)

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_extract_symlink_allowed_inside_root(self):
        member = tarfile.TarInfo("link")
        member.type = tarfile.SYMTYPE
        member.linkname = "target"
        data = _tar_with_member(member)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        safe_extract_tar(io.BytesIO(data), self.root, limits=limits)
        self.assertTrue(os.path.islink(str(self.root / "link")))


    def test_extract_opt_in_hardlink_is_explicitly_rejected(self):
        member = tarfile.TarInfo("hard")
        member.type = tarfile.LNKTYPE
        member.linkname = "target"
        data = _tar_with_member(member)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(data), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.UNSUPPORTED_MEMBER)
        self.assertFalse(os.path.lexists(str(self.root / "hard")))

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_extract_forward_order_link_graph_escape_blocked(self):
        first = tarfile.TarInfo("a")
        first.type = tarfile.SYMTYPE
        first.linkname = "b/../outside"
        second = tarfile.TarInfo("b")
        second.type = tarfile.SYMTYPE
        second.linkname = "."
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(first)
            tf.addfile(second)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(buffer.getvalue()), self.root, limits=limits)
        self.assertFalse(os.path.lexists(str(self.root / "a")))

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_extract_opt_in_link_inside_root_still_allowed(self):
        payload = b"inside"
        directory = tarfile.TarInfo("real")
        directory.type = tarfile.DIRTYPE
        link = tarfile.TarInfo("alias")
        link.type = tarfile.SYMTYPE
        link.linkname = "real"
        regular = tarfile.TarInfo("alias/new.txt")
        regular.size = len(payload)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(directory)
            tf.addfile(link)
            tf.addfile(regular, io.BytesIO(payload))
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        safe_extract_tar(io.BytesIO(buffer.getvalue()), self.root, limits=limits)
        self.assertEqual((self.root / "real" / "new.txt").read_bytes(), payload)

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_extract_opt_in_link_chain_escape_blocked(self):
        payload = b"ARBITRARY-OUTSIDE-WRITE"
        directory = tarfile.TarInfo("deep")
        directory.type = tarfile.DIRTYPE
        first = tarfile.TarInfo("deep/link")
        first.type = tarfile.SYMTYPE
        first.linkname = ".."
        second = tarfile.TarInfo("deep/link/evil")
        second.type = tarfile.SYMTYPE
        second.linkname = ".."
        regular = tarfile.TarInfo("evil/pwned.txt")
        regular.size = len(payload)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(directory)
            tf.addfile(first)
            tf.addfile(second)
            tf.addfile(regular, io.BytesIO(payload))
        limits = ArchiveLimits(
            no_symlinks=False,
            allow_links=True,
            max_file_bytes=1024,
            max_total_bytes=1024,
        )
        with self.assertRaises(PathCageError):
            safe_extract_tar(io.BytesIO(buffer.getvalue()), self.root, limits=limits)
        self.assertFalse((self.root.parent / "pwned.txt").exists())


class TellOnlyReader:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._data) - self._pos
        end = min(len(self._data), self._pos + size)
        chunk = self._data[self._pos:end]
        self._pos = end
        return chunk

    def tell(self):
        return self._pos


class RawProxyReader:
    def __init__(self, raw):
        self.raw = raw

    def read(self, size=-1):
        return self.raw.read(size)


def _pax_record(key, value):
    base = key + "=" + value + "\n"
    length = len(base) + 2
    while True:
        record = str(length) + " " + base
        if len(record) == length:
            return record
        length = len(record)


def _tar_padding(data):
    return b"\0" * ((512 - len(data) % 512) % 512)


def _pax_sparse10_tar(fields, entries, logical_size=2):
    pax_data = "".join(
        [
            _pax_record("GNU.sparse.major", "1"),
            _pax_record("GNU.sparse.minor", "0"),
            _pax_record("GNU.sparse.realsize", str(logical_size)),
        ]
    ).encode()
    pax = tarfile.TarInfo("pax")
    pax.type = tarfile.XHDTYPE
    pax.size = len(pax_data)
    member = tarfile.TarInfo("sparse")
    member.type = tarfile.REGTYPE
    member.size = 0
    sparse_map = str(fields).encode() + b"\n" + b"".join(str(value).encode() + b"\n" for value in entries)
    return (
        pax.tobuf() + pax_data + _tar_padding(pax_data)
        + member.tobuf()
        + sparse_map + _tar_padding(sparse_map)
        + b"ab" + _tar_padding(b"ab")
        + b"\0" * 1024
    )


def _unknown_type_tar(member_size):
    member = tarfile.TarInfo("unknown")
    member.type = b"Z"
    member.size = member_size
    payload = b"\0" * member_size
    return member.tobuf() + payload + _tar_padding(payload) + b"\0" * 1024


class TarRound3RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_stream_proxy_raw_chain_to_external_gzip_fails_closed(self):
        tar_data = make_tar([("a.txt", b"x")])
        compressed = gzip.compress(tar_data)
        gzip_reader = gzip.GzipFile(fileobj=io.BytesIO(compressed))
        proxied = RawProxyReader(gzip_reader)
        with tarfile.open(fileobj=proxied, mode="r|*") as tf:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(tf, root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_tell_only_compressed_reader_raises_typed_error_not_attribute_error(self):
        compressed = gzip.compress(make_tar([("a.txt", b"x")]))
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(TellOnlyReader(compressed), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)

    def test_cyclic_wrapper_chain_fails_closed_instead_of_recursing_forever(self):
        class CyclicReader:
            def __init__(self, data):
                self._data = io.BytesIO(data)
                self.fileobj = self

            def read(self, size=-1):
                return self._data.read(size)

            def tell(self):
                return self._data.tell()

            def seek(self, offset, whence=0):
                return self._data.seek(offset, whence)

            def seekable(self):
                return True

        reader = CyclicReader(make_tar([("a.txt", b"x")]))
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(reader, root=self.root)
        self.assertIn(ctx.exception.code, {ErrorCode.COMPRESSION_RATIO, ErrorCode.INVALID_ARCHIVE})

    def test_compressed_unknown_typeflag_is_rejected_before_payload_skip(self):
        data = gzip.compress(_unknown_type_tar(20000))
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.UNSUPPORTED_MEMBER)

    def test_sparse10_map_bytes_count_toward_total_decompressed_budget(self):
        entries = [0] * 20000
        data = gzip.compress(_pax_sparse10_tar(10000, entries))
        limits = ArchiveLimits(max_total_bytes=8192, max_compression_ratio=1000000.0)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)

    def test_sparse10_map_bytes_count_toward_compression_ratio_budget(self):
        entries = [0] * 20000
        data = gzip.compress(_pax_sparse10_tar(10000, entries))
        self.assertGreater(len(data), 0)
        limits = ArchiveLimits(
            max_total_bytes=200000,
            max_compression_ratio=5.0,
            max_file_bytes=1000,
            max_files=10,
        )
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)


class DecompressingRawReader(io.RawIOBase):
    def __init__(self, compressed):
        super().__init__()
        self._reader = gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb")

    def readable(self):
        return True

    def read(self, size=-1):
        return self._reader.read(size)


def _octal_field(value, width):
    digits = oct(value)[2:].encode("ascii")
    return digits.rjust(width - 1, b"0") + b"\0"


def _rewrite_tar_checksum(block):
    block[148:156] = b"        "
    checksum = sum(block)
    block[148:156] = ("%06o\0 " % checksum).encode("ascii")


def _legacy_sparse_extension_block(extended):
    block = bytearray(512)
    block[0:12] = _octal_field(1, 12)
    block[12:24] = _octal_field(1, 12)
    block[504] = 1 if extended else 0
    return bytes(block)


def _legacy_sparse_tar(extension_blocks, truncate_extension=False):
    member = tarfile.TarInfo("sparse")
    member.type = tarfile.GNUTYPE_SPARSE
    member.size = 0
    header = bytearray(member.tobuf(format=tarfile.GNU_FORMAT))
    header[386:398] = _octal_field(0, 12)
    header[398:410] = _octal_field(1, 12)
    header[482] = 1 if extension_blocks else 0
    header[483:495] = _octal_field(1, 12)
    _rewrite_tar_checksum(header)
    extensions = b"".join(
        _legacy_sparse_extension_block(True)
        for index in range(extension_blocks)
    )
    if truncate_extension and extensions:
        extensions = extensions[:100]
    return bytes(header) + extensions


class TarRound4RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_custom_decompressing_raw_reader_fails_closed_for_ratio(self):
        payload = b"0" * 200000
        tar_data = make_tar([("zeros.txt", payload)])
        compressed = gzip.compress(tar_data)
        reader = DecompressingRawReader(compressed)
        limits = ArchiveLimits(max_compression_ratio=2.0, max_file_bytes=300000, max_total_bytes=300000)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(reader, root=self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)

    def test_budget_is_enforced_inside_tarfile_open_before_first_member(self):
        data = gzip.compress(make_tar([("a.txt", b"x")]))
        errors = []
        real_open = tarfile.open

        def spy_open(*args, **kwargs):
            try:
                return real_open(*args, **kwargs)
            except Exception as exc:
                errors.append(exc)
                raise

        tarfile.open = spy_open
        try:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(
                    io.BytesIO(data),
                    root=self.root,
                    limits=ArchiveLimits(max_total_bytes=256),
                )
        finally:
            tarfile.open = real_open
        self.assertEqual(ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)
        self.assertTrue(errors)
        self.assertIsInstance(errors[0], PathCageError)

    def test_legacy_gnu_sparse_extension_chain_is_bounded_with_typed_error(self):
        data = _legacy_sparse_tar(200)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

    def test_legacy_gnu_sparse_truncated_extension_has_typed_error_not_index_error(self):
        data = _legacy_sparse_tar(1, truncate_extension=True)
        with self.assertRaises(PathCageError) as ctx:
            inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)



class DecoderSpy:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.max_lengths = []
        self.output_lengths = []

    def decompress(self, data, max_length=-1):
        self.max_lengths.append(max_length)
        out = self.wrapped.decompress(data, max_length)
        self.output_lengths.append(len(out))
        return out

    def __getattr__(self, name):
        return getattr(self.wrapped, name)


class TarRound5RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _assert_strict_bomb_decoder(self, kind, compressed, module, attribute):
        spies = []
        real_factory = getattr(module, attribute)

        def factory(*args, **kwargs):
            spy = DecoderSpy(real_factory(*args, **kwargs))
            spies.append(spy)
            return spy

        limits = ArchiveLimits(max_compression_ratio=2.0, max_file_bytes=300000, max_total_bytes=300000)
        ceiling = int(2.0 * len(compressed))
        setattr(module, attribute, factory)
        try:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
        finally:
            setattr(module, attribute, real_factory)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO, kind)
        self.assertTrue(spies, kind)
        for spy in spies:
            produced_before = 0
            probe_output = 0
            self.assertTrue(spy.max_lengths, kind)
            for max_length, output_length in zip(spy.max_lengths, spy.output_lengths):
                self.assertGreater(max_length, 0, kind)
                self.assertLessEqual(output_length, max_length, kind)
                if produced_before == ceiling and max_length == 1:
                    probe_output += output_length
                    self.assertLessEqual(probe_output, 1, kind)
                    continue
                self.assertLessEqual(max_length, ceiling - produced_before, kind)
                produced_before += output_length
                self.assertLessEqual(produced_before, ceiling, kind)

    def test_decompression_bombs_stop_at_strict_decoder_ceiling(self):
        payload = b"0" * 200000
        tar_data = make_tar([("zeros.txt", payload)])
        cases = [
            ("gz", gzip.compress(tar_data), archive_impl.zlib, "decompressobj"),
            ("bz2", bz2.compress(tar_data), archive_impl.bz2, "BZ2Decompressor"),
            ("xz", lzma.compress(tar_data, format=lzma.FORMAT_XZ), archive_impl.lzma, "LZMADecompressor"),
            ("lzma-alone", lzma.compress(tar_data, format=lzma.FORMAT_ALONE), archive_impl.lzma, "LZMADecompressor"),
        ]
        for kind, compressed, module, attribute in cases:
            with self.subTest(kind=kind):
                self._assert_strict_bomb_decoder(kind, compressed, module, attribute)

    def test_plain_tar_exactly_at_byte_ceiling_extracts_without_truncation(self):
        payload = b"x" * 100
        data = make_tar([("a.txt", payload)])
        limits = ArchiveLimits(max_total_bytes=len(data), max_file_bytes=len(payload))
        report = safe_extract_tar(io.BytesIO(data), self.root, limits=limits)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((self.root / "a.txt").read_bytes(), payload)

    def test_compressed_late_validation_failure_leaves_no_partial_outputs(self):
        first = tarfile.TarInfo("first.txt")
        first_payload = b"first"
        first.size = len(first_payload)
        second = tarfile.TarInfo("../evil.txt")
        second_payload = b"evil"
        second.size = len(second_payload)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(first, io.BytesIO(first_payload))
            tf.addfile(second, io.BytesIO(second_payload))
        compressed = gzip.compress(buffer.getvalue())
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(compressed), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_supported_compressed_tars_extract_through_strict_readers(self):
        payload = b"payload" * 20
        tar_data = make_tar([("a.txt", payload)])
        cases = [
            ("gz", gzip.compress(tar_data)),
            ("bz2", bz2.compress(tar_data)),
            ("xz", lzma.compress(tar_data, format=lzma.FORMAT_XZ)),
        ]
        for kind, compressed in cases:
            with self.subTest(kind=kind):
                destination = self.root / kind
                destination.mkdir()
                report = safe_extract_tar(io.BytesIO(compressed), destination)
                self.assertEqual(report.total_uncompressed, len(payload))
                self.assertEqual((destination / "a.txt").read_bytes(), payload)

    def test_lzma_alone_nondefault_properties_and_dictionary_extracts(self):
        payload = b"abc" * 100
        tar_data = make_tar([("a.txt", payload)])
        filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 65536, "lc": 0, "lp": 2, "pb": 0}]
        compressed = lzma.compress(tar_data, format=lzma.FORMAT_ALONE, filters=filters)
        self.assertNotEqual(compressed[0], 0x5D)
        report = safe_extract_tar(io.BytesIO(compressed), self.root)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((self.root / "a.txt").read_bytes(), payload)


class TarRound6RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_compressible_first_member_and_incompressible_second_meet_aggregate_ratio(self):
        zeros = b"0" * 500000
        noise = random.Random(1337).randbytes(100000)
        tar_data = make_tar([("zeros.bin", zeros), ("random.bin", noise)])
        compressed = gzip.compress(tar_data)
        self.assertGreater(len(compressed), 65536)
        self.assertLessEqual(len(tar_data) / len(compressed), 6.0)
        self.assertGreater(500000 / 65536, 6.0)
        limits = ArchiveLimits(
            max_compression_ratio=6.0,
            max_file_bytes=600000,
            max_total_bytes=700000,
        )
        report = inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
        self.assertEqual(report.total_uncompressed, 600000)

    def test_over_ratio_bomb_fails_before_output_exceeds_aggregate_allowance(self):
        payload = b"0" * 200000
        tar_data = make_tar([("zeros.txt", payload)])
        compressed = gzip.compress(tar_data)
        limits = ArchiveLimits(
            max_compression_ratio=2.0,
            max_file_bytes=300000,
            max_total_bytes=300000,
        )
        ceiling = int(2.0 * len(compressed))
        spies = []
        real_factory = archive_impl.zlib.decompressobj

        def factory(*args, **kwargs):
            spy = DecoderSpy(real_factory(*args, **kwargs))
            spies.append(spy)
            return spy

        archive_impl.zlib.decompressobj = factory
        try:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
        finally:
            archive_impl.zlib.decompressobj = real_factory
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)
        self.assertTrue(spies)
        for spy in spies:
            produced_before = 0
            probe_output = 0
            for max_length, output_length in zip(spy.max_lengths, spy.output_lengths):
                self.assertLessEqual(output_length, max_length)
                if produced_before == ceiling and max_length == 1:
                    probe_output += output_length
                    continue
                produced_before += output_length
            self.assertLessEqual(produced_before, ceiling)
            self.assertLessEqual(probe_output, 1)

    def test_lzma_memlimit_blocks_huge_dictionary(self):
        tar_data = make_tar([("a.txt", b"x")])
        compressed = bytearray(lzma.compress(tar_data, format=lzma.FORMAT_ALONE))
        compressed[1:5] = (128 * 1024 * 1024).to_bytes(4, "little")
        factories = []
        real_factory = archive_impl.lzma.LZMADecompressor

        def factory(*args, **kwargs):
            factories.append(kwargs)
            return real_factory(*args, **kwargs)

        archive_impl.lzma.LZMADecompressor = factory
        try:
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(io.BytesIO(bytes(compressed)), root=self.root)
        finally:
            archive_impl.lzma.LZMADecompressor = real_factory
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertTrue(factories)
        for kwargs in factories:
            self.assertEqual(kwargs.get("memlimit"), archive_impl._LZMA_DECODER_MEMLIMIT)

    def test_lzma_alone_zero_dictionary_opens_cleanly(self):
        payload = b"zero dictionary"
        tar_data = make_tar([("a.txt", payload)])
        compressed = bytearray(lzma.compress(tar_data, format=lzma.FORMAT_ALONE))
        compressed[1:5] = (0).to_bytes(4, "little")
        report = safe_extract_tar(io.BytesIO(bytes(compressed)), self.root)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((self.root / "a.txt").read_bytes(), payload)

    def test_multimember_gzip_stream_decodes_without_replaying_trailing_bytes(self):
        payload = b"gzip payload" * 20
        tar_data = make_tar([("a.txt", payload)])
        first = gzip.compress(tar_data[:1024])
        second = gzip.compress(tar_data[1024:])
        report = safe_extract_tar(io.BytesIO(first + second), self.root)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((self.root / "a.txt").read_bytes(), payload)

    def test_nul_padded_concatenated_xz_streams_decode_cleanly(self):
        payload = b"xz payload" * 20
        tar_data = make_tar([("a.txt", payload)])
        first = lzma.compress(tar_data[:1024], format=lzma.FORMAT_XZ)
        second = lzma.compress(tar_data[1024:], format=lzma.FORMAT_XZ)
        combined = first + b"\0" * 8 + second + b"\0" * 4
        report = safe_extract_tar(io.BytesIO(combined), self.root)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((self.root / "a.txt").read_bytes(), payload)

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_dangling_symlink_referent_and_overwrite_are_rolled_back(self):
        dangling_payload = b"created through link"
        dangling = tarfile.TarInfo("dangling")
        dangling.size = len(dangling_payload)
        overwrite_payload = b"overwritten"
        overwrite = tarfile.TarInfo("kept.txt")
        overwrite.size = len(overwrite_payload)
        first_link = tarfile.TarInfo("a")
        first_link.type = tarfile.SYMTYPE
        first_link.linkname = "b/../outside"
        second_link = tarfile.TarInfo("b")
        second_link.type = tarfile.SYMTYPE
        second_link.linkname = "."
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(dangling, io.BytesIO(dangling_payload))
            tf.addfile(overwrite, io.BytesIO(overwrite_payload))
            tf.addfile(first_link)
            tf.addfile(second_link)
        compressed = gzip.compress(buffer.getvalue())
        os.symlink("created.txt", str(self.root / "dangling"))
        (self.root / "kept.txt").write_bytes(b"original")
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(io.BytesIO(compressed), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        self.assertFalse((self.root / "created.txt").exists())
        self.assertEqual((self.root / "kept.txt").read_bytes(), b"original")
        self.assertTrue(os.path.islink(str(self.root / "dangling")))
        self.assertFalse(any(name.startswith(".pypathcage-backup-") for name in os.listdir(str(self.root))))


def _strip_tar_end_blocks(data):
    end = len(data)
    zero_block = b"\0" * tarfile.BLOCKSIZE
    while end >= tarfile.BLOCKSIZE and data[end - tarfile.BLOCKSIZE:end] == zero_block:
        end -= tarfile.BLOCKSIZE
    return data[:end]


def _streaming_plain_reader(data):
    return archive_impl._PrefixReplayReader(b"", io.BytesIO(data))


class TarRound7RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination))
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def test_successful_file_replacement_does_not_mutate_hardlinked_original(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        outside = self.root.parent / "outside-hardlink.txt"
        self._hardlink_or_skip(victim, outside)
        original_identity = (victim.stat().st_dev, victim.stat().st_ino)
        data = make_tar([("victim.txt", b"replacement")])
        safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(victim.read_bytes(), b"replacement")
        self.assertEqual(outside.read_bytes(), b"original")
        self.assertEqual((outside.stat().st_dev, outside.stat().st_ino), original_identity)
        self.assertNotEqual((victim.stat().st_dev, victim.stat().st_ino), original_identity)

    def test_failed_file_replacement_restores_exact_original_inode(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        outside = self.root.parent / "outside-hardlink.txt"
        self._hardlink_or_skip(victim, outside)
        original_identity = (victim.stat().st_dev, victim.stat().st_ino)
        data = make_tar([("victim.txt", b"replacement"), ("../evil.txt", b"x")])
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((victim.stat().st_dev, victim.stat().st_ino), original_identity)
        self.assertEqual(outside.read_bytes(), b"original")
        self.assertFalse(any(name.startswith(".pypathcage-backup-") for name in os.listdir(str(self.root))))

    def test_restore_failure_is_not_suppressed_and_backup_remains_in_parent(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        data = make_tar([("victim.txt", b"replacement"), ("../evil.txt", b"x")])
        real_replace = os.replace

        def fail_backup_restore(src, dst, *args, **kwargs):
            if ".pypathcage-backup-" in os.fspath(src):
                raise OSError("injected restore failure")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "replace", fail_backup_restore):
            with self.assertRaises(PathCageError) as ctx:
                safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIsInstance(ctx.exception.__cause__, OSError)
        backups = [path for path in self.root.iterdir() if path.name.startswith(".pypathcage-backup-")]
        self.assertTrue(backups)
        self.assertTrue(all(path.parent == self.root for path in backups))
        self.assertTrue(any(path.read_bytes() == b"original" for path in backups))
        self.assertEqual(victim.read_bytes(), b"replacement")

    def test_file_replaced_by_link_restores_exact_original_inode(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        outside = self.root.parent / "outside-hardlink.txt"
        self._hardlink_or_skip(victim, outside)
        original_identity = (victim.stat().st_dev, victim.stat().st_ino)
        link = tarfile.TarInfo("victim.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "."
        evil = tarfile.TarInfo("../evil.txt")
        evil.size = 1
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(link)
            tf.addfile(evil, io.BytesIO(b"x"))
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(_streaming_plain_reader(buffer.getvalue()), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((victim.stat().st_dev, victim.stat().st_ino), original_identity)
        self.assertEqual(outside.read_bytes(), b"original")

    def test_partial_directory_chain_rolls_back_when_later_mkdir_fails(self):
        data = make_tar([("alpha/beta/file.txt", b"x")])
        real_mkdir = os.mkdir

        def fail_second_mkdir(path, *args, **kwargs):
            if os.fspath(path).endswith(os.path.join("alpha", "beta")):
                raise OSError("injected mkdir failure")
            return real_mkdir(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "mkdir", fail_second_mkdir):
            with self.assertRaises(PathCageError):
                safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertFalse((self.root / "alpha").exists())

    def test_xz_padding_at_exact_output_ceiling_is_accepted(self):
        payload = b"x" * 100
        tar_data = _strip_tar_end_blocks(make_tar([("a.txt", payload)]))
        limits = ArchiveLimits(max_total_bytes=len(tar_data), max_compression_ratio=1000000.0)
        for padding_length in (4, 8):
            with self.subTest(padding_length=padding_length):
                compressed = lzma.compress(tar_data, format=lzma.FORMAT_XZ) + b"\0" * padding_length
                report = inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
                self.assertEqual(report.regular_files, 1)
                destination = self.root / "out-{0}".format(padding_length)
                destination.mkdir()
                extracted = safe_extract_tar(io.BytesIO(compressed), destination, limits=limits)
                self.assertEqual(extracted.total_uncompressed, len(payload))
                self.assertEqual((destination / "a.txt").read_bytes(), payload)

    def test_huge_finite_compression_ratio_does_not_overflow_boundary(self):
        data = gzip.compress(make_tar([("a.txt", b"x")]))
        limits = ArchiveLimits(max_compression_ratio=1e308)
        report = inspect_tar(io.BytesIO(data), root=self.root, limits=limits)
        self.assertEqual(report.regular_files, 1)

    def test_ratio_ceiling_and_check_share_exact_integer_boundary(self):
        ratio = 77.33333333333333
        compressed_size = 19602
        limits = ArchiveLimits(max_compression_ratio=ratio, max_total_bytes=10000000)
        allowance = archive_impl._tar_output_ceiling(limits, compressed_size)
        fraction = Fraction(ratio)
        exact = (compressed_size * fraction.numerator) // fraction.denominator
        self.assertEqual(exact, 1515887)
        self.assertEqual(allowance, exact)
        archive_impl._check_tar_compression_ratio(allowance, True, compressed_size, limits)
        with self.assertRaises(PathCageError) as ctx:
            archive_impl._check_tar_compression_ratio(allowance + 1, True, compressed_size, limits)
        self.assertEqual(ctx.exception.code, ErrorCode.COMPRESSION_RATIO)

    def test_signed_checksum_plain_tar_header_is_not_misread_as_lzma(self):
        member = tarfile.TarInfo("a")
        member.size = 0
        header = bytearray(member.tobuf())
        header[0:14] = bytes([0x5D]) + b"\xff" * 12 + b"\0"
        checksum_input = bytearray(header)
        checksum_input[148:156] = b" " * 8
        signed = sum(byte if byte < 128 else byte - 256 for byte in checksum_input)
        header[148:156] = ("%06o\0 " % signed).encode("ascii")
        data = bytes(header) + b"\0" * 1024
        report = inspect_tar(io.BytesIO(data), root=self.root)
        self.assertEqual(report.member_count, 1)


class TarRound8RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination))
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def test_atomic_replacement_uses_same_parent_backup_and_never_unlinks_destination(self):
        nested = self.root / "nested"
        nested.mkdir()
        victim = nested / "victim.txt"
        victim.write_bytes(b"original")
        outside = self.root.parent / "outside-hardlink.txt"
        self._hardlink_or_skip(victim, outside)
        original_identity = (victim.stat().st_dev, victim.stat().st_ino)
        victim_real = os.path.realpath(os.fspath(victim))
        nested_real = os.path.realpath(os.fspath(nested))
        data = make_tar([("nested/victim.txt", b"replacement"), ("../evil.txt", b"x")])
        real_link = os.link
        real_replace = os.replace
        real_unlink = os.unlink
        backup_links = []
        events = []

        def link_spy(src, dst, *args, **kwargs):
            backup_links.append((os.fspath(src), os.fspath(dst)))
            return real_link(src, dst, *args, **kwargs)

        def replace_spy(src, dst, *args, **kwargs):
            events.append(("replace", os.fspath(src), os.fspath(dst)))
            return real_replace(src, dst, *args, **kwargs)

        def unlink_spy(path, *args, **kwargs):
            events.append(("unlink", os.fspath(path)))
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "link", link_spy):
            with mock.patch.object(archive_impl.os, "replace", replace_spy):
                with mock.patch.object(archive_impl.os, "unlink", unlink_spy):
                    with self.assertRaises(PathCageError) as ctx:
                        safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        backup_paths = [dst for _src, dst in backup_links if os.path.basename(dst).startswith(".pypathcage-backup-")]
        self.assertTrue(backup_paths)
        self.assertTrue(all(os.path.dirname(path) == nested_real for path in backup_paths))
        victim_unlinks = [event for event in events if event[0] == "unlink" and event[1] == victim_real]
        self.assertEqual(victim_unlinks, [])
        victim_replaces = [event for event in events if event[0] == "replace" and event[2] == victim_real]
        self.assertGreaterEqual(len(victim_replaces), 2)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((victim.stat().st_dev, victim.stat().st_ino), original_identity)
        self.assertEqual(outside.read_bytes(), b"original")
        self.assertFalse(any(name.startswith(".pypathcage-backup-") for name in os.listdir(str(nested))))

    def test_xz_exact_ceiling_consumes_footer_and_padding_before_accepting(self):
        payload = random.Random(907).randbytes(4096)
        tar_data = _strip_tar_end_blocks(make_tar([("a.bin", payload)]))
        compressed = lzma.compress(tar_data, format=lzma.FORMAT_XZ) + b"\0" * 8
        limits = ArchiveLimits(
            max_total_bytes=len(tar_data),
            max_compression_ratio=1000000.0,
            max_file_bytes=len(payload),
        )
        spies = []
        real_factory = archive_impl.lzma.LZMADecompressor

        def factory(*args, **kwargs):
            spy = DecoderSpy(real_factory(*args, **kwargs))
            spies.append(spy)
            return spy

        destination = self.root / "exact"
        destination.mkdir()
        with mock.patch.object(archive_impl, "_CHUNK", 17):
            with mock.patch.object(archive_impl.lzma, "LZMADecompressor", factory):
                report = safe_extract_tar(io.BytesIO(compressed), destination, limits=limits)
        self.assertEqual(report.total_uncompressed, len(payload))
        self.assertEqual((destination / "a.bin").read_bytes(), payload)
        self.assertTrue(spies)
        self.assertTrue(any(max_length == 1 for spy in spies for max_length in spy.max_lengths))

    def test_xz_one_payload_byte_past_exact_ceiling_raises_limit(self):
        payload = random.Random(907).randbytes(4096)
        exact_tar = _strip_tar_end_blocks(make_tar([("a.bin", payload)]))
        over_tar = _strip_tar_end_blocks(make_tar([("a.bin", payload + b"z")]))
        compressed = lzma.compress(over_tar, format=lzma.FORMAT_XZ) + b"\0" * 8
        limits = ArchiveLimits(
            max_total_bytes=len(exact_tar),
            max_compression_ratio=1000000.0,
            max_file_bytes=len(payload) + 1,
        )
        destination = self.root / "over"
        destination.mkdir()
        with mock.patch.object(archive_impl, "_CHUNK", 17):
            with self.assertRaises(PathCageError) as ctx:
                safe_extract_tar(io.BytesIO(compressed), destination, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)

    def test_short_read_pipe_gets_full_tar_header_before_lzma_choice(self):
        try:
            import fcntl
            import termios
        except ImportError:
            self.skipTest("pipe short-read control requires fcntl")

        member = tarfile.TarInfo("]")
        member.size = 0
        header = bytearray(member.tobuf())
        header[0:14] = bytes([0x5D, 0, 0, 1, 0]) + b"\xff" * 8 + b"\0"
        header[148:156] = b" " * 8
        header[148:156] = ("%06o\0 " % sum(header)).encode("ascii")
        data = bytes(header) + b"\0" * 1024
        self.assertTrue(archive_impl._valid_lzma_alone_header(data))
        self.assertTrue(archive_impl._looks_like_plain_tar_header(data))

        read_fd, write_fd = os.pipe()
        reader = None
        writer = None
        stop = threading.Event()
        writer_errors = []

        def pipe_bytes_available():
            result = fcntl.ioctl(read_fd, termios.FIONREAD, struct.pack("I", 0))
            return struct.unpack("I", result)[0]

        def write_chunks():
            try:
                offset = 32
                while offset < tarfile.BLOCKSIZE and not stop.is_set():
                    while pipe_bytes_available() != 0 and not stop.is_set():
                        time.sleep(0.0005)
                    if stop.is_set():
                        break
                    written = os.write(write_fd, data[offset:offset + 32])
                    offset += written
                if not stop.is_set() and offset >= tarfile.BLOCKSIZE:
                    os.write(write_fd, data[tarfile.BLOCKSIZE:])
            except OSError as exc:
                writer_errors.append(exc)
            finally:
                try:
                    os.close(write_fd)
                except OSError:
                    pass

        try:
            os.write(write_fd, data[:32])
            writer = threading.Thread(target=write_chunks)
            writer.start()
            reader = os.fdopen(read_fd, "rb", buffering=0)
            report = inspect_tar(reader, root=self.root)
            writer.join(2)
            self.assertFalse(writer.is_alive())
            self.assertEqual(writer_errors, [])
            self.assertEqual(report.member_count, 1)
            self.assertEqual(report.names, ["]"])
        finally:
            stop.set()
            if reader is None:
                try:
                    os.close(read_fd)
                except OSError:
                    pass
            else:
                reader.close()
            if writer is None:
                try:
                    os.close(write_fd)
                except OSError:
                    pass
            else:
                writer.join(2)


class TarRound9RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination), follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def _hardlink_symlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination), follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("symlink hard links unsupported: {0}".format(exc))
        faithful = (
            os.path.islink(os.fspath(destination))
            and os.lstat(os.fspath(destination)).st_ino == os.lstat(os.fspath(source)).st_ino
            and os.lstat(os.fspath(destination)).st_dev == os.lstat(os.fspath(source)).st_dev
        )
        try:
            os.unlink(os.fspath(destination))
        except OSError:
            pass
        if not faithful:
            self.skipTest("symlink hard links are not faithful on this platform")

    def _assert_no_pypathcage_artifacts(self):
        prefixes = (".pypathcage-backup-", ".pypathcage-tmp-", ".pypathcage-stage-")
        leftovers = [name for name in os.listdir(os.fspath(self.root)) if name.startswith(prefixes)]
        self.assertEqual(leftovers, [])

    def _symlink_archive(self, include_evil):
        link = tarfile.TarInfo("victim.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "."
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(link)
            if include_evil:
                evil = tarfile.TarInfo("../evil.txt")
                evil.size = 1
                tf.addfile(evil, io.BytesIO(b"x"))
        return buffer.getvalue()

    def _xz_with_trailing(self):
        valid = make_tar([("victim.txt", b"replacement"), ("created.txt", b"created")])
        trailing = random.Random(910).randbytes(70000)
        return lzma.compress(valid + trailing, format=lzma.FORMAT_XZ), len(valid)

    def test_failed_file_publication_leaves_original_inode_and_removes_prepared_backup(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        outside = self.root.parent / "outside-hardlink.txt"
        self._hardlink_or_skip(victim, outside)
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        victim_real = os.path.realpath(os.fspath(victim))
        data = make_tar([("victim.txt", b"replacement")])
        real_replace = os.replace
        real_unlink = os.unlink
        backup_unlinks = []

        def fail_publish(src, dst, *args, **kwargs):
            if os.fspath(dst) == victim_real and not os.path.basename(os.fspath(src)).startswith(".pypathcage-backup-"):
                raise OSError("injected publish failure")
            return real_replace(src, dst, *args, **kwargs)

        def unlink_spy(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)).startswith(".pypathcage-backup-"):
                backup_unlinks.append(os.fspath(path))
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "replace", fail_publish):
            with mock.patch.object(archive_impl.os, "unlink", unlink_spy):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertTrue(backup_unlinks)
        self._assert_no_pypathcage_artifacts()

    def test_hardlink_backup_failure_fails_closed_before_touching_destination(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        data = make_tar([("victim.txt", b"replacement")])
        real_link = os.link

        def fail_backup_link(src, dst, *args, **kwargs):
            if os.path.basename(os.fspath(dst)).startswith(".pypathcage-backup-"):
                raise OSError("injected hardlink failure")
            return real_link(src, dst, *args, **kwargs)

        replace_calls = []
        real_replace = os.replace

        def replace_spy(src, dst, *args, **kwargs):
            replace_calls.append((os.fspath(src), os.fspath(dst)))
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "link", fail_backup_link):
            with mock.patch.object(archive_impl.os, "replace", replace_spy):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(replace_calls, [])
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self._assert_no_pypathcage_artifacts()

    def test_failed_symlink_publication_leaves_original_inode_and_removes_prepared_backup(self):
        if not has_symlink_support():
            self.skipTest("symlinks unsupported")
        victim = self.root / "victim.txt"
        os.symlink("old-target.txt", os.fspath(victim))
        probe = self.root / "probe-backup"
        self._hardlink_symlink_or_skip(victim, probe)
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        victim_real = os.path.join(os.path.realpath(os.fspath(self.root)), "victim.txt")
        data = self._symlink_archive(include_evil=False)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        real_replace = os.replace
        real_unlink = os.unlink
        backup_unlinks = []

        def fail_publish(src, dst, *args, **kwargs):
            if os.fspath(dst) == victim_real and not os.path.basename(os.fspath(src)).startswith(".pypathcage-backup-"):
                raise OSError("injected publish failure")
            return real_replace(src, dst, *args, **kwargs)

        def unlink_spy(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)).startswith(".pypathcage-backup-"):
                backup_unlinks.append(os.fspath(path))
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "replace", fail_publish):
            with mock.patch.object(archive_impl.os, "unlink", unlink_spy):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(data), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertTrue(os.path.islink(os.fspath(victim)))
        self.assertEqual(os.readlink(os.fspath(victim)), "old-target.txt")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertTrue(backup_unlinks)
        self._assert_no_pypathcage_artifacts()

    def test_symlink_replacement_rollback_restores_original_symlink_inode(self):
        if not has_symlink_support():
            self.skipTest("symlinks unsupported")
        victim = self.root / "victim.txt"
        os.symlink("old-target.txt", os.fspath(victim))
        probe = self.root / "probe-backup"
        self._hardlink_symlink_or_skip(victim, probe)
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        data = self._symlink_archive(include_evil=True)
        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with self.assertRaises(PathCageError) as ctx:
            safe_extract_tar(_streaming_plain_reader(data), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.TRAVERSAL)
        self.assertTrue(os.path.islink(os.fspath(victim)))
        self.assertEqual(os.readlink(os.fspath(victim)), "old-target.txt")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self._assert_no_pypathcage_artifacts()

    def test_xz_trailing_output_past_byte_ceiling_rejected_and_extraction_rolls_back(self):
        compressed, valid_len = self._xz_with_trailing()
        limits = ArchiveLimits(max_total_bytes=valid_len + 128, max_compression_ratio=1000000.0)
        with self.assertRaises(PathCageError) as inspect_ctx:
            inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
        self.assertEqual(inspect_ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)

        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        victim_real = os.path.realpath(os.fspath(victim))
        real_replace = os.replace
        replace_events = []

        def replace_spy(src, dst, *args, **kwargs):
            replace_events.append((os.fspath(src), os.fspath(dst)))
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "replace", replace_spy):
            with self.assertRaises(PathCageError) as extract_ctx:
                safe_extract_tar(io.BytesIO(compressed), self.root, limits=limits)
        self.assertEqual(extract_ctx.exception.code, ErrorCode.TOTAL_TOO_LARGE)
        victim_replaces = [event for event in replace_events if event[1] == victim_real]
        self.assertGreaterEqual(len(victim_replaces), 2)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertFalse((self.root / "created.txt").exists())
        self._assert_no_pypathcage_artifacts()

    def test_xz_trailing_output_past_ratio_ceiling_rejected_by_both_apis(self):
        compressed, valid_len = self._xz_with_trailing()
        self.assertLess(valid_len, len(compressed))
        limits = ArchiveLimits(max_total_bytes=1000000, max_compression_ratio=1.0)
        self.assertEqual(archive_impl._compression_ratio_byte_allowance(len(compressed), limits), len(compressed))
        with self.assertRaises(PathCageError) as inspect_ctx:
            inspect_tar(io.BytesIO(compressed), root=self.root, limits=limits)
        self.assertEqual(inspect_ctx.exception.code, ErrorCode.COMPRESSION_RATIO)
        with self.assertRaises(PathCageError) as extract_ctx:
            safe_extract_tar(io.BytesIO(compressed), self.root, limits=limits)
        self.assertEqual(extract_ctx.exception.code, ErrorCode.COMPRESSION_RATIO)
        self.assertFalse((self.root / "victim.txt").exists())
        self.assertFalse((self.root / "created.txt").exists())
        self._assert_no_pypathcage_artifacts()

    def test_xz_corrupt_footer_after_tar_end_rejected_and_extraction_rolls_back(self):
        compressed, _valid_len = self._xz_with_trailing()
        corrupted = bytearray(compressed)
        corrupted[-1] ^= 1
        corrupted = bytes(corrupted)
        with self.assertRaises(PathCageError) as inspect_ctx:
            inspect_tar(io.BytesIO(corrupted), root=self.root)
        self.assertEqual(inspect_ctx.exception.code, ErrorCode.INVALID_ARCHIVE)

        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        with self.assertRaises(PathCageError) as extract_ctx:
            safe_extract_tar(io.BytesIO(corrupted), self.root)
        self.assertEqual(extract_ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertFalse((self.root / "created.txt").exists())
        self._assert_no_pypathcage_artifacts()

    def test_nonblocking_none_read_during_sniff_rejected_before_lzma_probe(self):
        if not hasattr(os, "set_blocking"):
            self.skipTest("nonblocking pipe control unsupported")
        partial = bytes([0x5D, 0, 0, 1, 0]) + b"\xff" * 8 + b"\0" + b"name-in-tar-header"
        self.assertEqual(len(partial), 32)
        read_fd, write_fd = os.pipe()
        reader = None
        try:
            os.set_blocking(read_fd, False)
            os.write(write_fd, partial)
            reader = os.fdopen(read_fd, "rb", buffering=0)
            real_probe = archive_impl._valid_lzma_alone_header
            with mock.patch.object(archive_impl, "_valid_lzma_alone_header", wraps=real_probe) as probe_spy:
                with self.assertRaises(PathCageError) as ctx:
                    inspect_tar(reader, root=self.root)
            self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
            self.assertIn("nonblocking", str(ctx.exception))
            self.assertEqual(probe_spy.call_count, 0)
        finally:
            if reader is not None:
                reader.close()
            else:
                try:
                    os.close(read_fd)
                except OSError:
                    pass
            try:
                os.close(write_fd)
            except OSError:
                pass


class _PipeWriteWouldBlock(Exception):
    pass


def _write_all_to_pipe(write_fd, data):
    view = memoryview(data)
    while len(view):
        try:
            written = os.write(write_fd, view)
        except BlockingIOError as exc:
            raise _PipeWriteWouldBlock() from exc
        if written <= 0:
            raise OSError("pipe write made no progress")
        view = view[written:]


@contextmanager
def _nonblocking_pipe(data):
    read_fd, write_fd = os.pipe()
    reader = None
    try:
        os.set_blocking(read_fd, False)
        os.set_blocking(write_fd, False)
        _write_all_to_pipe(write_fd, data)
        reader = os.fdopen(read_fd, "rb", buffering=0)
        read_fd = -1
        yield reader, write_fd
    finally:
        if reader is not None:
            reader.close()
        elif read_fd >= 0:
            try:
                os.close(read_fd)
            except OSError:
                pass
        try:
            os.close(write_fd)
        except OSError:
            pass


class TarRound10RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _require_nonblocking_pipes(self):
        if not hasattr(os, "set_blocking"):
            self.skipTest("nonblocking pipe control unsupported")

    @contextmanager
    def _pipe_or_skip(self, data):
        try:
            with _nonblocking_pipe(data) as pipe:
                yield pipe
        except _PipeWriteWouldBlock:
            self.skipTest("pipe capacity is too small for the archive fixture")

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination), follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def _assert_no_pypathcage_artifacts(self):
        prefixes = (".pypathcage-backup-", ".pypathcage-tmp-", ".pypathcage-stage-")
        leftovers = [name for name in os.listdir(os.fspath(self.root)) if name.startswith(prefixes)]
        self.assertEqual(leftovers, [])

    def test_tar_budget_reader_rejects_none_instead_of_eof(self):
        class NoneReader:
            def read(self, size=-1):
                return None

        reader = archive_impl._TarBudgetReader(NoneReader(), ArchiveLimits(), False, None)
        with self.assertRaises(PathCageError) as ctx:
            reader.read(1)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIn("nonblocking", str(ctx.exception))

    def test_nonblocking_none_after_sniffing_rejected_during_prefix_replay(self):
        self._require_nonblocking_pipes()
        data = make_tar([("a.txt", b"x")])
        self.assertEqual(len(data) % (tarfile.BLOCKSIZE * 20), 0)
        with self._pipe_or_skip(data[:tarfile.BLOCKSIZE]) as (reader, _write_fd):
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(reader, root=self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIn("nonblocking", str(ctx.exception))

    def test_nonblocking_none_after_sniffing_rejected_inside_compressed_reader(self):
        payload = random.Random(1010).randbytes(4096)
        compressed = gzip.compress(make_tar([("random.bin", payload)]))
        self.assertGreater(len(compressed), tarfile.BLOCKSIZE)
        stream = io.BytesIO(compressed)
        real_read = stream.read
        state = {"sniffed": False}

        def read(size=-1):
            if not state["sniffed"]:
                data = real_read(size)
                if stream.tell() >= tarfile.BLOCKSIZE:
                    state["sniffed"] = True
                return data
            return None

        with mock.patch.object(stream, "read", side_effect=read):
            with self.assertRaises(PathCageError) as ctx:
                inspect_tar(stream, root=self.root)
        self.assertTrue(state["sniffed"])
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIn("nonblocking compressed tar stream", str(ctx.exception))

    def test_nonblocking_none_during_post_tar_drain_rejected_by_inspection(self):
        self._require_nonblocking_pipes()
        data = make_tar([("a.txt", b"x")])
        self.assertEqual(len(data) % (tarfile.BLOCKSIZE * 20), 0)
        real_drain = archive_impl._drain_guarded_tar_stream
        with mock.patch.object(archive_impl, "_drain_guarded_tar_stream", wraps=real_drain) as drain_spy:
            with self._pipe_or_skip(data) as (reader, _write_fd):
                with self.assertRaises(PathCageError) as ctx:
                    inspect_tar(reader, root=self.root)
        self.assertEqual(drain_spy.call_count, 1)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIn("nonblocking", str(ctx.exception))

    def test_nonblocking_none_during_post_tar_drain_rolls_back_extraction(self):
        self._require_nonblocking_pipes()
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        probe = self.root / "probe-backup"
        self._hardlink_or_skip(victim, probe)
        os.unlink(os.fspath(probe))
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        data = make_tar([("victim.txt", b"replacement"), ("created.txt", b"created")])
        self.assertEqual(len(data) % (tarfile.BLOCKSIZE * 20), 0)
        real_drain = archive_impl._drain_guarded_tar_stream
        with mock.patch.object(archive_impl, "_drain_guarded_tar_stream", wraps=real_drain) as drain_spy:
            with self._pipe_or_skip(data) as (reader, _write_fd):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(reader, self.root)
        self.assertEqual(drain_spy.call_count, 1)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertIn("nonblocking", str(ctx.exception))
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertFalse((self.root / "created.txt").exists())
        self._assert_no_pypathcage_artifacts()

    def test_failed_publication_backup_unlink_is_retried_by_cleanup(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        probe = self.root / "probe-backup"
        self._hardlink_or_skip(victim, probe)
        os.unlink(os.fspath(probe))
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        victim_real = os.path.realpath(os.fspath(victim))
        data = make_tar([("victim.txt", b"replacement")])
        real_replace = os.replace
        real_unlink = os.unlink
        backup_unlink_attempts = []

        def fail_publish(src, dst, *args, **kwargs):
            if os.fspath(dst) == victim_real and not os.path.basename(os.fspath(src)).startswith(".pypathcage-backup-"):
                raise OSError("injected publish failure")
            return real_replace(src, dst, *args, **kwargs)

        def fail_first_backup_unlink(path, *args, **kwargs):
            if os.path.basename(os.fspath(path)).startswith(".pypathcage-backup-"):
                backup_unlink_attempts.append(os.fspath(path))
                if len(backup_unlink_attempts) == 1:
                    raise OSError("injected backup unlink failure")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "replace", fail_publish):
            with mock.patch.object(archive_impl.os, "unlink", fail_first_backup_unlink):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertGreaterEqual(len(backup_unlink_attempts), 2)
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self._assert_no_pypathcage_artifacts()


class TarRound11RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination), follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def _hardlink_probe_or_skip(self):
        probe = self.root / "hardlink-probe"
        probe_link = self.root / "hardlink-probe-link"
        probe.write_bytes(b"probe")
        self._hardlink_or_skip(probe, probe_link)
        os.unlink(os.fspath(probe))
        os.unlink(os.fspath(probe_link))

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_retained_prepared_backup_in_new_directory_is_removed_before_rmdir(self):
        self._hardlink_probe_or_skip()
        original_payload = b"original"
        replacement_payload = b"replacement"
        original = tarfile.TarInfo("newdir/target")
        original.size = len(original_payload)
        link = tarfile.TarInfo("linkdir")
        link.type = tarfile.SYMTYPE
        link.linkname = "newdir"
        replacement = tarfile.TarInfo("linkdir/target")
        replacement.size = len(replacement_payload)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(original, io.BytesIO(original_payload))
            tf.addfile(link)
            tf.addfile(replacement, io.BytesIO(replacement_payload))

        target_real = os.path.realpath(os.fspath(self.root / "newdir" / "target"))
        real_replace = os.replace
        real_unlink = os.unlink
        publish_attempts = []
        backup_unlink_attempts = []

        def fail_second_publish(src, dst, *args, **kwargs):
            src_name = os.fspath(src)
            dst_name = os.fspath(dst)
            if dst_name == target_real and os.path.basename(src_name).startswith(".pypathcage-tmp-"):
                publish_attempts.append(dst_name)
                if len(publish_attempts) == 2:
                    raise OSError("injected publish failure")
            return real_replace(src, dst, *args, **kwargs)

        def fail_first_backup_unlink(path, *args, **kwargs):
            path_name = os.fspath(path)
            if os.path.basename(path_name).startswith(".pypathcage-backup-"):
                backup_unlink_attempts.append(path_name)
                if len(backup_unlink_attempts) == 1:
                    raise OSError("injected backup unlink failure")
            return real_unlink(path, *args, **kwargs)

        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with mock.patch.object(archive_impl.os, "replace", fail_second_publish):
            with mock.patch.object(archive_impl.os, "unlink", fail_first_backup_unlink):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(buffer.getvalue()), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(len(publish_attempts), 2)
        self.assertEqual(len(backup_unlink_attempts), 2)
        self.assertFalse(os.path.lexists(os.fspath(self.root / "newdir")))
        self.assertFalse(os.path.lexists(os.fspath(self.root / "linkdir")))
        self.assertEqual(os.listdir(os.fspath(self.root)), [])

    def test_eio_backup_error_does_not_untrack_live_prepared_backup(self):
        self._hardlink_probe_or_skip()
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        created = archive_impl._CreatedOutputs(self.root)
        backup = created.prepare_path_replacement(victim)
        self.assertIsNotNone(backup)
        entry = (victim, backup)
        self.assertIn(entry, created._prepared_backups)
        backup_name = os.fspath(backup)
        real_lstat = os.lstat
        real_unlink = os.unlink
        backup_stat_attempts = []
        backup_unlink_attempts = []

        def fail_backup_stat(path, *args, **kwargs):
            if os.fspath(path) == backup_name:
                backup_stat_attempts.append(backup_name)
                raise OSError(errno.EIO, "injected backup stat failure")
            return real_lstat(path, *args, **kwargs)

        def fail_first_backup_unlink(path, *args, **kwargs):
            path_name = os.fspath(path)
            if path_name == backup_name:
                backup_unlink_attempts.append(path_name)
                if len(backup_unlink_attempts) == 1:
                    raise OSError(errno.EIO, "injected backup unlink failure")
            return real_unlink(path, *args, **kwargs)

        with mock.patch.object(archive_impl.os, "unlink", fail_first_backup_unlink):
            with mock.patch.object(archive_impl.os, "lstat", fail_backup_stat):
                created.discard_prepared_backup(victim, backup)
            self.assertIn(entry, created._prepared_backups)
            self.assertEqual(backup_stat_attempts, [])
            self.assertEqual(len(backup_unlink_attempts), 1)
            self.assertTrue(os.path.lexists(backup_name))
            created.discard_prepared_backup(victim, backup)
        self.assertNotIn(entry, created._prepared_backups)
        self.assertEqual(len(backup_unlink_attempts), 2)
        self.assertFalse(os.path.lexists(backup_name))


class TarRound12RegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "destination"
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _hardlink_or_skip(self, source, destination):
        try:
            os.link(os.fspath(source), os.fspath(destination), follow_symlinks=False)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("hard links unsupported: {0}".format(exc))

    def _hardlink_probe_or_skip(self):
        probe = self.root / "hardlink-probe"
        probe_link = self.root / "hardlink-probe-link"
        probe.write_bytes(b"probe")
        self._hardlink_or_skip(probe, probe_link)
        os.unlink(os.fspath(probe))
        os.unlink(os.fspath(probe_link))

    def test_backup_lstat_eio_aborts_before_unbacked_overwrite(self):
        victim = self.root / "victim.txt"
        victim.write_bytes(b"original")
        victim_real = os.path.realpath(os.fspath(victim))
        original_identity = (os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino)
        data = make_tar([("victim.txt", b"replacement")])
        real_prepare = archive_impl._CreatedOutputs.prepare_path_replacement
        real_lstat = os.lstat
        real_replace = os.replace
        backup_lstat_attempts = []
        publish_attempts = []

        def fail_backup_lstat(path, *args, **kwargs):
            if os.fspath(path) == victim_real:
                backup_lstat_attempts.append(os.fspath(path))
                raise OSError(errno.EIO, "injected destination stat failure")
            return real_lstat(path, *args, **kwargs)

        def prepare_with_flaky_lstat(created, path):
            if os.fspath(path) == victim_real:
                with mock.patch.object(archive_impl.os, "lstat", fail_backup_lstat):
                    return real_prepare(created, path)
            return real_prepare(created, path)

        def record_publish(src, dst, *args, **kwargs):
            if os.fspath(dst) == victim_real:
                publish_attempts.append(os.fspath(dst))
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(archive_impl._CreatedOutputs, "prepare_path_replacement", prepare_with_flaky_lstat):
            with mock.patch.object(archive_impl.os, "replace", record_publish):
                with self.assertRaises(PathCageError) as ctx:
                    safe_extract_tar(_streaming_plain_reader(data), self.root)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(backup_lstat_attempts, [victim_real])
        self.assertEqual(publish_attempts, [])
        self.assertEqual(victim.read_bytes(), b"original")
        self.assertEqual((os.lstat(os.fspath(victim)).st_dev, os.lstat(os.fspath(victim)).st_ino), original_identity)
        self.assertEqual(os.listdir(os.fspath(self.root)), ["victim.txt"])

    @unittest.skipUnless(has_symlink_support(), "symlinks unsupported")
    def test_failed_backup_verification_stays_tracked_for_rollback_unlink(self):
        self._hardlink_probe_or_skip()
        original_payload = b"original"
        replacement_payload = b"replacement"
        original = tarfile.TarInfo("newdir/target")
        original.size = len(original_payload)
        link = tarfile.TarInfo("linkdir")
        link.type = tarfile.SYMTYPE
        link.linkname = "newdir"
        replacement = tarfile.TarInfo("linkdir/target")
        replacement.size = len(replacement_payload)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tf:
            tf.addfile(original, io.BytesIO(original_payload))
            tf.addfile(link)
            tf.addfile(replacement, io.BytesIO(replacement_payload))

        real_lstat = os.lstat
        real_unlink = os.unlink
        real_replace = os.replace
        backup_stat_attempts = []
        backup_unlink_attempts = []
        backup_restore_attempts = []

        def fail_first_backup_stat(path, *args, **kwargs):
            path_name = os.fspath(path)
            if os.path.basename(path_name).startswith(".pypathcage-backup-") and not backup_stat_attempts:
                backup_stat_attempts.append(path_name)
                raise OSError(errno.EIO, "injected backup verification failure")
            return real_lstat(path, *args, **kwargs)

        def fail_first_backup_unlink(path, *args, **kwargs):
            path_name = os.fspath(path)
            if os.path.basename(path_name).startswith(".pypathcage-backup-"):
                backup_unlink_attempts.append(path_name)
                if len(backup_unlink_attempts) == 1:
                    raise OSError(errno.EIO, "injected backup unlink failure")
            return real_unlink(path, *args, **kwargs)

        def record_backup_restore(src, dst, *args, **kwargs):
            if os.path.basename(os.fspath(src)).startswith(".pypathcage-backup-"):
                backup_restore_attempts.append((os.fspath(src), os.fspath(dst)))
            return real_replace(src, dst, *args, **kwargs)

        limits = ArchiveLimits(no_symlinks=False, allow_links=True)
        with mock.patch.object(archive_impl.os, "lstat", fail_first_backup_stat):
            with mock.patch.object(archive_impl.os, "unlink", fail_first_backup_unlink):
                with mock.patch.object(archive_impl.os, "replace", record_backup_restore):
                    with self.assertRaises(PathCageError) as ctx:
                        safe_extract_tar(_streaming_plain_reader(buffer.getvalue()), self.root, limits=limits)
        self.assertEqual(ctx.exception.code, ErrorCode.INVALID_ARCHIVE)
        self.assertEqual(len(backup_stat_attempts), 1)
        self.assertEqual(len(backup_unlink_attempts), 2)
        self.assertEqual(backup_unlink_attempts[0], backup_unlink_attempts[1])
        self.assertEqual(backup_restore_attempts, [])
        self.assertFalse(os.path.lexists(os.fspath(self.root / "newdir")))
        self.assertFalse(os.path.lexists(os.fspath(self.root / "linkdir")))
        self.assertEqual(os.listdir(os.fspath(self.root)), [])


if __name__ == "__main__":
    unittest.main()

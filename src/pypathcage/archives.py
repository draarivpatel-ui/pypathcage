"""Safe inspection and extraction of ZIP and TAR archives.

The extractors never trust header declared sizes or names.  Every member is
validated lexically, every resolved target is contained, and extracted bytes
are counted while streaming so a spoofed or compressed header cannot defeat
the bomb limits.
"""

from __future__ import annotations

import bz2
import errno
import gzip
import io
import lzma
import math
import os
import stat
import struct
import tarfile
import unicodedata
import uuid
import zipfile
import zlib
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import IO, Dict, List, Optional, Set, Tuple, Union

from ._text import check_lexical, check_windows_lexical, decode_percent_layers, split_components
from .core import PathCage
from .errors import ErrorCode, PathCageError

PathLike = Union[str, "os.PathLike[str]"]

_CHUNK = 64 * 1024
_TAR_METADATA_MAX_BYTES = 64 * 1024
_LZMA_DECODER_MEMLIMIT = 64 * 1024 * 1024


@dataclass(frozen=True)
class ArchiveLimits:
    """Resource limits applied to a single inspection/extraction run."""

    max_files: int = 10_000
    max_file_bytes: int = 100 * 1024 * 1024
    max_total_bytes: int = 512 * 1024 * 1024
    max_compression_ratio: float = 200.0
    no_symlinks: bool = True
    allow_links: bool = False

    def __post_init__(self) -> None:
        if self.max_files < 0 or self.max_file_bytes < 0 or self.max_total_bytes < 0:
            raise ValueError("archive limits must be non-negative")
        if self.max_compression_ratio < 0:
            raise ValueError("compression ratio must be non-negative")
        if not math.isfinite(float(self.max_compression_ratio)):
            raise ValueError("compression ratio must be finite")


DEFAULT_LIMITS = ArchiveLimits()


@dataclass
class ArchiveReport:
    """Summary returned by the ``inspect_*`` helpers."""

    kind: str
    member_count: int
    regular_files: int
    directories: int
    links: int
    total_uncompressed: int
    names: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "member_count": self.member_count,
            "regular_files": self.regular_files,
            "directories": self.directories,
            "links": self.links,
            "total_uncompressed": self.total_uncompressed,
            "names": list(self.names),
        }


def _check_name(name: str, cage: PathCage) -> List[str]:
    """Lexically validate ``name`` and return its normalized path components.

    A member that names the root itself (``.`` or ``./``) returns an empty
    list; real tar writers emit that entry when archiving a directory with a
    trailing ``.`` and rejecting it would make ordinary archives unusable.
    """
    if name == "":
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has an empty name")
    check_lexical(name)
    check_windows_lexical(name)
    decode_percent_layers(name, name, inspect=True)
    if os.path.isabs(name) or name.startswith("/") or name.startswith("\\"):
        raise PathCageError(ErrorCode.ABSOLUTE_PATH, "archive member has an absolute path", name)
    raw_parts = list(split_components(name))
    if not raw_parts:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has no usable path", name)
    stack: List[str] = []
    for part in raw_parts:
        if part == "..":
            if not stack:
                raise PathCageError(ErrorCode.TRAVERSAL, "archive member escapes the root", name)
            stack.pop()
        elif part != ".":
            stack.append(part)
    if not stack:
        if all(part == "." for part in raw_parts):
            return []
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has no usable path", name)
    return stack


def _target_for(cage: Optional[PathCage], parts: List[str]) -> Optional[Path]:
    """Resolve the destination for ``parts`` inside ``cage``.

    Without a cage only the text is checked and ``None`` is returned.

    ``..`` components are applied with a stack rather than dropped, so a
    relative link target such as ``../target.txt`` resolves to its real
    location and cannot silently retarget a different in-root path.
    """
    stack: List[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                raise PathCageError(ErrorCode.TRAVERSAL, "path escapes the cage root", "/".join(parts))
            stack.pop()
        else:
            stack.append(part)
    if cage is None:
        return None
    if not stack:
        return Path(cage.root_real)
    return cage.resolve(os.path.join(*stack))


def _register_name(key: str, seen: Set[str], name: str) -> None:
    """Register a normalized member key, rejecting filesystem collisions.

    Keys are the already normalized path components, so ``a//b``, ``a/./b``
    and ``a/b`` all collapse to one key.  NFC normalization also catches
    names that are distinct byte strings but the same file on filesystems
    that normalize (macOS HFS+/APFS), where the later member would overwrite
    the earlier one.
    """
    decomposed = unicodedata.normalize("NFD", key)
    folded = unicodedata.normalize("NFC", decomposed.casefold())
    if folded in seen:
        raise PathCageError(ErrorCode.DUPLICATE_NAME, "filename collision after normalization", name)
    seen.add(folded)


def _open_zip(archive: Union[PathLike, IO[bytes]]) -> zipfile.ZipFile:
    """Open a ZIP; zipfile raises more than BadZipFile for a damaged directory."""
    try:
        return zipfile.ZipFile(archive, "r")
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OverflowError, EOFError, struct.error) as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read zip archive", str(exc)) from exc
    except OSError as exc:
        # Older Python versions seek before the start of the file here. Other
        # failures, such as a missing file, are not about the archive.
        if exc.errno != errno.EINVAL:
            raise
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read zip archive", str(exc)) from exc


def _zip_is_dir(info: zipfile.ZipInfo) -> bool:
    """True for a folder entry, also when a Windows tool ended it with a backslash."""
    if os.name == "nt" and info.orig_filename.endswith("\\"):
        # zipfile turned the backslash into a slash, so is_dir() cannot tell.
        return info.file_size == 0
    return info.is_dir() or (info.filename.endswith("\\") and info.file_size == 0)


def _check_zip_nul(info: zipfile.ZipInfo) -> None:
    """Reject a NUL byte, which zipfile hides by cutting the name there."""
    found = "\x00" in info.orig_filename
    # Python 3.12+ also takes the name from the Unicode path extra field
    # (0x7075), and cuts that one at a NUL byte too.
    extra, start = info.extra, 0
    while start + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, start)
        found = found or (tag == 0x7075 and b"\x00" in extra[start + 9 : start + 4 + size])
        start += 4 + size
    if found:
        raise PathCageError(ErrorCode.NUL_BYTE, "archive member name contains a NUL byte", info.filename)


def _register_zip_name(info: zipfile.ZipInfo, key: str, seen: Set[str], folders: Set[str], files: Set[str]) -> None:
    """Register one ZIP entry; the same folder may be listed more than once."""
    if _zip_is_dir(info):
        if key in folders:
            return
        folders.add(key)
    else:
        files.add(key)
    _register_name(key, seen, info.filename)


def _check_zip_tree(folders: Set[str], files: Set[str]) -> None:
    """Reject a file that another entry uses as a folder, before anything is written."""
    # With "/" sorted first, the entries below a name come right after it.
    ordered = sorted(folders | files, key=lambda name: name.replace("/", "\x00"))
    for name, following in zip(ordered, ordered[1:]):
        if name in files and following.startswith(name + "/"):
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member is both a file and a folder", name)


def _zip_is_symlink(info: zipfile.ZipInfo) -> bool:
    """True when a ZIP entry's Unix mode says it is a symbolic link."""
    return stat.S_ISLNK(info.external_attr >> 16)


def _check_zip_member(info: zipfile.ZipInfo) -> None:
    """Reject ZIP members whose type or encryption we cannot extract safely."""
    if _zip_is_symlink(info):
        # We never call ZipFile.extract, so a symlink entry would otherwise
        # be written as a regular file containing the link target.  Reject it
        # instead of silently changing what the archive says the entry is.
        raise PathCageError(ErrorCode.SYMLINK, "ZIP symlink members are not supported", info.filename)
    if info.flag_bits & 0x1:
        raise PathCageError(ErrorCode.UNSUPPORTED_MEMBER, "encrypted ZIP members are not supported", info.filename)


def _check_zip_ratio(info: zipfile.ZipInfo, size: int, limits: ArchiveLimits) -> None:
    """Reject a member that holds far more bytes than its compressed size allows."""
    if size <= 0:
        return
    if info.compress_size <= 0:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "member has data but no compressed bytes", info.filename)
    ratio = size / info.compress_size
    if ratio > limits.max_compression_ratio:
        raise PathCageError(ErrorCode.COMPRESSION_RATIO, "member compression ratio is too high", round(ratio, 2))


def _open_staged(parent: Path) -> Tuple[IO[bytes], str]:
    """Create a new sibling file for one atomic rename.

    Unlike :mod:`tempfile`, this follows the umask, so extracted files get the
    same permissions as any other new file.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _ in range(100):
        staged = os.fspath(parent / ".pypathcage-tmp-{0}".format(uuid.uuid4().hex))
        try:
            return os.fdopen(os.open(staged, flags, 0o666), "wb"), staged
        except FileExistsError:
            continue
    raise FileExistsError("could not allocate a staging path")


def _keep_mode(staged: str, existing: Optional[os.stat_result]) -> None:
    """Give a replacement file the permissions of the regular file it replaces."""
    if existing is not None and stat.S_ISREG(existing.st_mode):
        os.chmod(staged, stat.S_IMODE(existing.st_mode) & 0o777)


def _write_stream(
    source: IO[bytes],
    destination: IO[bytes],
    *,
    limit: int,
    label: str,
    declared: Optional[int] = None,
) -> int:
    """Copy a member stream while enforcing the byte limit on real bytes.

    When ``declared`` is supplied, a header that claims more than the limit is
    rejected immediately.  The running total still counts every byte actually
    read, so an understated header cannot defeat the limit either.
    """
    if declared is not None and declared > limit:
        raise PathCageError(ErrorCode.FILE_TOO_LARGE, "member exceeds the single-file byte limit", label)
    total = 0
    while True:
        try:
            chunk = source.read(_CHUNK)
        except (OSError, EOFError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read archive member", label) from exc
        if chunk is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking archive member stream cannot be read reliably",
                label,
            )
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise PathCageError(ErrorCode.FILE_TOO_LARGE, "member exceeds the single-file byte limit", label)
        destination.write(chunk)
    return total


def _stream_is_seekable(stream: IO[bytes]) -> bool:
    """Return whether a file-like object can seek, failing closed on ambiguity."""
    try:
        if not callable(getattr(stream, "seek", None)):
            return False
        seekable = getattr(stream, "seekable", None)
        if not callable(seekable):
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "archive stream seekability cannot be established",
            )
        return bool(seekable())
    except PathCageError:
        raise
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation) as exc:
        raise PathCageError(
            ErrorCode.INVALID_ARCHIVE,
            "archive stream seekability cannot be established",
        ) from exc


def _stream_positions(stream: IO[bytes]) -> Optional[Tuple[int, int]]:
    """Return a seekable stream's current and end positions without moving it."""
    try:
        if not _stream_is_seekable(stream):
            return None
        start = stream.tell()
        stream.seek(0, os.SEEK_END)
        end = stream.tell()
        stream.seek(start, os.SEEK_SET)
        return start, end
    except PathCageError:
        raise
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation) as exc:
        raise PathCageError(
            ErrorCode.INVALID_ARCHIVE,
            "archive stream positions cannot be established",
        ) from exc


def _remaining_stream_bytes(stream: IO[bytes]) -> Optional[int]:
    """Measure the bytes remaining in a seekable compressed input stream."""
    positions = _stream_positions(stream)
    if positions is None:
        return None
    start, end = positions
    return max(0, end - start)



class _PrefixReplayReader:
    """Replay bytes consumed while sniffing a non-seekable input."""

    def __init__(self, prefix: bytes, source: IO[bytes]) -> None:
        self._prefix = bytearray(prefix)
        self.raw = source

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._prefix) + _CHUNK
        size = max(0, size)
        if self._prefix:
            head = bytes(self._prefix[:size])
            del self._prefix[:len(head)]
            if len(head) == size:
                return head
            rest = self.raw.read(size - len(head))
            if rest is None:
                raise PathCageError(
                    ErrorCode.INVALID_ARCHIVE,
                    "nonblocking tar stream cannot be read reliably",
                )
            return head + rest
        data = self.raw.read(size)
        if data is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking tar stream cannot be read reliably",
            )
        return data


class _TarBudgetReader:
    """Logical TAR-byte reader that caps output before tarfile sees it."""

    def __init__(
        self,
        source: IO[bytes],
        limits: ArchiveLimits,
        compressed: bool,
        compressed_size: Optional[int],
    ) -> None:
        self.raw = source
        self._limits = limits
        self._compressed = compressed
        self._compressed_size = compressed_size
        self._position = 0
        self._highwater = 0
        self._closed = False
        self._origin: Optional[int] = None
        if not compressed:
            try:
                self._origin = int(source.tell())
            except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
                self._origin = None

    def _budget_limit(self) -> int:
        if self._compressed:
            return _tar_output_ceiling(self._limits, self._compressed_size)
        return self._limits.max_total_bytes

    def _check(self) -> None:
        if self._highwater > self._limits.max_total_bytes:
            raise PathCageError(
                ErrorCode.TOTAL_TOO_LARGE,
                "tar stream exceeds the total uncompressed limit",
                self._highwater,
            )
        _check_tar_compression_ratio(self._highwater, self._compressed, self._compressed_size, self._limits)

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("read from a closed tar budget reader")
        if size is None or size < 0:
            parts = []
            while True:
                chunk = self.read(_CHUNK)
                if not chunk:
                    return b"".join(parts)
                parts.append(chunk)
        if size == 0:
            return b""
        remaining = self._budget_limit() - self._position
        if remaining < 0:
            self._check()
        size = min(size, remaining + 1)
        data = self.raw.read(size)
        if data is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking tar stream cannot be read reliably",
            )
        self._position += len(data)
        self._highwater = max(self._highwater, self._position)
        self._check()
        return data

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        view = memoryview(buffer).cast("B")
        view[: len(data)] = data
        return len(data)

    def tell(self) -> int:
        return self._position

    def seekable(self) -> bool:
        if self._compressed or self._origin is None:
            return False
        try:
            seekable = getattr(self.raw, "seekable", None)
            return bool(seekable()) if callable(seekable) else callable(getattr(self.raw, "seek", None))
        except (OSError, ValueError, io.UnsupportedOperation):
            return False

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if not self.seekable() or self._origin is None:
            raise io.UnsupportedOperation("seek")
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._position + offset
        elif whence == os.SEEK_END:
            current = self.raw.tell()
            end = self.raw.seek(0, os.SEEK_END)
            self.raw.seek(current, os.SEEK_SET)
            target = end - self._origin + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise ValueError("negative tar stream position")
        if target > self._limits.max_total_bytes:
            raise PathCageError(
                ErrorCode.TOTAL_TOO_LARGE,
                "tar stream exceeds the total uncompressed limit",
                target,
            )
        self.raw.seek(self._origin + target, os.SEEK_SET)
        self._position = target
        self._highwater = max(self._highwater, self._position)
        self._check()
        return self._position

    def close(self) -> None:
        self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed


def _compression_ratio_byte_allowance(compressed_size: int, limits: ArchiveLimits) -> int:
    """Return the exact integer output allowance for a compressed input size."""
    ratio = Fraction(limits.max_compression_ratio)
    return (compressed_size * ratio.numerator) // ratio.denominator


def _tar_output_ceiling(limits: ArchiveLimits, compressed_size: Optional[int]) -> int:
    """Return the strict decompressed-byte ceiling for a TAR input."""
    budget = limits.max_total_bytes
    if compressed_size is not None and compressed_size > 0:
        budget = min(budget, _compression_ratio_byte_allowance(compressed_size, limits))
    return budget


def _raise_tar_output_ceiling(limits: ArchiveLimits, compressed_size: Optional[int]) -> None:
    """Raise the limit whose ceiling stops decompressed output."""
    ratio_budget = None
    if compressed_size is not None and compressed_size > 0:
        ratio_budget = _compression_ratio_byte_allowance(compressed_size, limits)
    if ratio_budget is not None and ratio_budget < limits.max_total_bytes:
        raise PathCageError(
            ErrorCode.COMPRESSION_RATIO,
            "tar compression ratio is too high",
            round(limits.max_compression_ratio, 2),
        )
    raise PathCageError(
        ErrorCode.TOTAL_TOO_LARGE,
        "tar stream exceeds the total uncompressed limit",
        limits.max_total_bytes + 1,
    )


class _StrictDecompressReader:
    """Streaming decompressor that never emits beyond the output ceiling.

    The low-level decompressor receives ``max_length`` on every step.  This
    keeps gzip, bzip2 and LZMA implementations from filling their own buffers
    with output that pypathcage has not yet authorized.
    """

    def __init__(
        self,
        source: IO[bytes],
        comptype: str,
        limits: ArchiveLimits,
        compressed_size: int,
    ) -> None:
        self.raw = source
        self.comptype = comptype
        self._limits = limits
        self._compressed_size = compressed_size
        self._ceiling = _tar_output_ceiling(limits, compressed_size)
        self._decoder = self._new_decoder()
        self._pending_input = bytearray()
        self._zlib_pending = b""
        self._compressed_read = 0
        self._produced = 0
        self._raw_eof = False
        self._stream_done = False
        self._closed = False
        self._out = bytearray()

    def _new_decoder(self) -> object:
        if self.comptype == "gz":
            return zlib.decompressobj(16 + zlib.MAX_WBITS)
        if self.comptype == "bz2":
            return bz2.BZ2Decompressor()
        if self.comptype in {"xz", "lzma"}:
            return lzma.LZMADecompressor(format=lzma.FORMAT_AUTO, memlimit=_LZMA_DECODER_MEMLIMIT)
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "unsupported tar compression format", self.comptype)

    def _read_compressed(self) -> None:
        if self._raw_eof:
            return
        remaining = self._compressed_size - self._compressed_read
        if remaining <= 0:
            self._raw_eof = True
            return
        try:
            chunk = self.raw.read(min(_CHUNK, remaining))
        except (OSError, EOFError, ValueError) as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read compressed tar input") from exc
        if chunk is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking compressed tar stream cannot be read reliably",
            )
        if not chunk:
            self._raw_eof = True
            return
        self._compressed_read += len(chunk)
        self._pending_input.extend(chunk)

    def _take_compressed_input(self) -> bytes:
        if not self._pending_input:
            self._read_compressed()
        if not self._pending_input:
            return b""
        data = bytes(self._pending_input)
        self._pending_input.clear()
        return data

    def _prepend_compressed_input(self, data: bytes) -> None:
        if data:
            self._pending_input = bytearray(data) + self._pending_input

    def _discard_gzip_padding(self) -> None:
        if self.comptype != "gz":
            return
        while True:
            while self._pending_input and self._pending_input[0] == 0:
                del self._pending_input[0]
            if self._pending_input or self._raw_eof or self._compressed_read >= self._compressed_size:
                return
            self._read_compressed()

    def _discard_xz_padding(self) -> None:
        if self.comptype != "xz":
            return
        padding = 0
        while True:
            while self._pending_input and self._pending_input[0] == 0:
                del self._pending_input[0]
                padding += 1
            if self._pending_input:
                if padding % 4:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "xz stream padding is not aligned")
                return
            if self._raw_eof or self._compressed_read >= self._compressed_size:
                if padding % 4:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "xz stream padding is not aligned")
                return
            self._read_compressed()

    def _discard_stream_padding(self) -> None:
        if self.comptype == "gz":
            self._discard_gzip_padding()
        elif self.comptype == "xz":
            self._discard_xz_padding()

    def _rotate_decoder_if_needed(self) -> bool:
        if not self._decoder.eof:
            return True
        if not self._pending_input and not self._zlib_pending and not self._raw_eof:
            self._read_compressed()
        self._discard_stream_padding()
        if self._pending_input or self._zlib_pending:
            self._decoder = self._new_decoder()
            self._zlib_pending = b""
            return True
        self._stream_done = True
        return False

    def _decompress_step(self, max_out: int) -> bytes:
        if not self._rotate_decoder_if_needed():
            return b""
        if self.comptype == "gz":
            if self._zlib_pending:
                data = self._zlib_pending
                self._zlib_pending = b""
            else:
                data = self._take_compressed_input()
            if not data:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream is truncated")
            try:
                out = self._decoder.decompress(data, max_out)
            except zlib.error as exc:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream is invalid") from exc
            self._zlib_pending = self._decoder.unconsumed_tail
            if self._decoder.eof:
                self._zlib_pending = b""
                self._prepend_compressed_input(self._decoder.unused_data)
            return out

        if self._decoder.needs_input:
            data = self._take_compressed_input()
            if not data:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream is truncated")
        else:
            data = b""
        try:
            out = self._decoder.decompress(data, max_out)
        except (OSError, EOFError, ValueError, lzma.LZMAError) as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream is invalid") from exc
        if self._decoder.eof:
            self._prepend_compressed_input(self._decoder.unused_data)
        return out

    def _check_aggregate_ratio(self) -> None:
        _check_tar_compression_ratio(self._produced, True, self._compressed_size, self._limits)

    def _decompressor_state(self) -> Tuple[object, ...]:
        return (
            self._compressed_read,
            len(self._pending_input),
            len(self._zlib_pending),
            self._decoder.eof,
            getattr(self._decoder, "needs_input", None),
        )

    def _payload_past_ceiling(self) -> bool:
        """Consume trailer bytes at the ceiling and report only real payload."""
        if self._stream_done:
            return False
        idle_steps = 0
        steps = 0
        max_steps = max(64, (self._compressed_size + 32) * 2)
        while not self._stream_done:
            before = self._decompressor_state()
            out = self._decompress_step(1)
            if out:
                return True
            steps += 1
            if steps > max_steps:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream made no progress")
            after = self._decompressor_state()
            if before != after:
                idle_steps = 0
            else:
                idle_steps += 1
                if idle_steps > 32:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream made no progress")
        return False

    def _fill(self, target: int) -> None:
        idle_steps = 0
        while len(self._out) < target and not self._stream_done:
            self._check_aggregate_ratio()
            remaining = self._ceiling - self._produced
            if remaining <= 0:
                if self._payload_past_ceiling():
                    _raise_tar_output_ceiling(self._limits, self._compressed_size)
                self._stream_done = True
                break
            max_out = min(target - len(self._out), remaining)
            if max_out <= 0:
                break
            before = (
                self._compressed_read,
                len(self._pending_input),
                len(self._zlib_pending),
                self._decoder.eof,
                getattr(self._decoder, "needs_input", None),
            )
            out = self._decompress_step(max_out)
            if len(out) > max_out or self._produced + len(out) > self._ceiling:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "decompressor exceeded its output ceiling")
            if out:
                self._produced += len(out)
                self._out.extend(out)
            after = (
                self._compressed_read,
                len(self._pending_input),
                len(self._zlib_pending),
                self._decoder.eof,
                getattr(self._decoder, "needs_input", None),
            )
            if out or before != after:
                idle_steps = 0
            else:
                idle_steps += 1
                if idle_steps > 32:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar stream made no progress")
            if self._produced >= self._ceiling and self._payload_past_ceiling():
                _raise_tar_output_ceiling(self._limits, self._compressed_size)

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("read from a closed strict decompressor")
        if size is None or size < 0:
            parts = []
            while True:
                chunk = self.read(_CHUNK)
                if not chunk:
                    return b"".join(parts)
                parts.append(chunk)
        if size == 0:
            return b""
        self._fill(size)
        count = min(size, len(self._out))
        data = bytes(self._out[:count])
        del self._out[:count]
        return data

    def readinto(self, buffer) -> int:
        data = self.read(len(buffer))
        view = memoryview(buffer).cast("B")
        view[: len(data)] = data
        return len(data)

    def close(self) -> None:
        self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed


class _PreparedTarInput:
    def __init__(
        self,
        fileobj: _TarBudgetReader,
        mode: str,
        compressed: bool,
        compressed_size: Optional[int],
        closeables: List[object],
    ) -> None:
        self.fileobj = fileobj
        self.mode = mode
        self.compressed = compressed
        self.compressed_size = compressed_size
        self.closeables = closeables

    def close(self) -> None:
        for obj in reversed(self.closeables):
            try:
                close = getattr(obj, "close", None)
                if callable(close):
                    close()
            except Exception:
                pass


def _looks_like_plain_tar_header(prefix: bytes) -> bool:
    """Return whether a 512-byte prefix is a checksum-valid TAR header."""
    if len(prefix) < tarfile.BLOCKSIZE or prefix[:tarfile.BLOCKSIZE] == b"\0" * tarfile.BLOCKSIZE:
        return False
    try:
        stored = tarfile.nti(prefix[148:156])
    except (ValueError, tarfile.TarError):
        return False
    unsigned = sum(prefix[:148]) + (8 * 32) + sum(prefix[156:tarfile.BLOCKSIZE])
    signed = (
        sum(byte if byte < 128 else byte - 256 for byte in prefix[:148])
        + (8 * 32)
        + sum(byte if byte < 128 else byte - 256 for byte in prefix[156:tarfile.BLOCKSIZE])
    )
    return stored in (unsigned, signed)


def _valid_lzma_alone_header(prefix: bytes) -> bool:
    """Recognize plausible LZMA-alone headers without one hardcoded prefix."""
    if len(prefix) < 14:
        return False
    if prefix[:tarfile.BLOCKSIZE] == b"\0" * tarfile.BLOCKSIZE:
        return False
    props = prefix[0]
    if props >= 225:
        return False
    remainder = props % 45
    lp = remainder // 9
    lc = remainder % 9
    if lc + lp > 4:
        return False
    dict_size = int.from_bytes(prefix[1:5], "little")
    if dict_size not in (0, 0xFFFFFFFF):
        power = 1 << (dict_size.bit_length() - 1)
        if dict_size != power and dict_size != power + (power >> 1):
            return False
    uncompressed_size = int.from_bytes(prefix[5:13], "little")
    if uncompressed_size != 0xFFFFFFFFFFFFFFFF and uncompressed_size >= (1 << 38):
        return False
    return prefix[13] == 0


def _tar_compression_type(prefix: bytes) -> Optional[str]:
    if prefix.startswith(b"\x1f\x8b\x08"):
        return "gz"
    if prefix[0:3] == b"BZh" and prefix[4:10] == b"1AY&SY":
        return "bz2"
    if prefix.startswith(b"\xfd7zXZ"):
        return "xz"
    if _valid_lzma_alone_header(prefix) and not _looks_like_plain_tar_header(prefix):
        return "lzma"
    if prefix.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    return None


def _decompress_tar_reader(
    fileobj: IO[bytes],
    comptype: str,
    limits: ArchiveLimits,
    compressed_size: int,
) -> object:
    if comptype in {"gz", "bz2", "xz", "lzma"}:
        return _StrictDecompressReader(fileobj, comptype, limits, compressed_size)
    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "unsupported tar compression format", comptype)


def _read_sniff_header(stream: IO[bytes], size: int) -> bytes:
    """Read up to ``size`` bytes, continuing past short reads until EOF."""
    parts = []
    total = 0
    while total < size:
        chunk = stream.read(size - total)
        if chunk is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking tar stream cannot be sniffed reliably",
            )
        if not chunk:
            break
        parts.append(chunk)
        total += len(chunk)
    return b"".join(parts)


def _prepare_tar_input(archive: Union[PathLike, IO[bytes]], limits: ArchiveLimits) -> _PreparedTarInput:
    closeables: List[object] = []
    if isinstance(archive, (str, bytes, os.PathLike)):
        raw = open(archive, "rb")
        closeables.append(raw)
    else:
        raw = archive

    potentially_compressed = _tar_stream_is_compressed(raw, archive)
    compressed_size = None
    input_stream = raw
    compressed = potentially_compressed

    if not potentially_compressed:
        prefix = b""
        if _stream_is_seekable(raw):
            position = raw.tell()
            prefix = _read_sniff_header(raw, tarfile.BLOCKSIZE)
            raw.seek(position, os.SEEK_SET)
        else:
            prefix = _read_sniff_header(raw, tarfile.BLOCKSIZE)
            if prefix:
                input_stream = _PrefixReplayReader(prefix, raw)
        comptype = _tar_compression_type(prefix)
        if comptype is not None:
            compressed = True
            compressed_size = _remaining_stream_bytes(raw)
            if comptype == "zstd":
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "unsupported tar compression format", comptype)
            if compressed_size is None:
                raise PathCageError(
                    ErrorCode.COMPRESSION_RATIO,
                    "compressed tar input size cannot be determined",
                )
            input_stream = _decompress_tar_reader(input_stream, comptype, limits, compressed_size)
            closeables.append(input_stream)

    if compressed:
        if compressed_size is None:
            raise PathCageError(
                ErrorCode.COMPRESSION_RATIO,
                "compressed tar input size cannot be determined",
            )
        if compressed_size <= 0:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar input is empty")

    budgeted = _TarBudgetReader(input_stream, limits, compressed, compressed_size)
    mode = "r|" if compressed or not budgeted.seekable() else "r:"
    return _PreparedTarInput(budgeted, mode, compressed, compressed_size, closeables)


def _open_checked_tar(
    archive: Union[PathLike, IO[bytes]],
    limits: ArchiveLimits,
    tarinfo: Optional[type] = None,
) -> Tuple[tarfile.TarFile, _PreparedTarInput]:
    kwargs = {}
    if tarinfo is not None:
        kwargs["tarinfo"] = tarinfo
    prepared = _prepare_tar_input(archive, limits)
    try:
        return tarfile.open(fileobj=prepared.fileobj, mode=prepared.mode, **kwargs), prepared
    except Exception:
        prepared.close()
        raise


def _open_guarded_tar(
    archive: Union[PathLike, IO[bytes]],
    limits: ArchiveLimits,
) -> Tuple[tarfile.TarFile, _PreparedTarInput]:
    """Open a TAR through the guarded reader and normalize implementation errors."""
    try:
        return _open_checked_tar(archive, limits, tarinfo=_limited_tarinfo_class())
    except PathCageError:
        raise
    except tarfile.TarError as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar archive", str(exc)) from exc
    except (AttributeError, OSError, EOFError, ValueError, lzma.LZMAError, io.UnsupportedOperation) as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar archive", str(exc)) from exc


def _is_tar_compression_wrapper(fileobj: object) -> bool:
    """Identify compression wrappers, including subclasses and zstd readers."""
    for cls in type(fileobj).__mro__:
        module = cls.__module__
        name = cls.__name__
        if (module, name) in {
            ("gzip", "GzipFile"),
            ("bz2", "BZ2File"),
            ("lzma", "LZMAFile"),
        }:
            return True
        if name == "ZstdFile" and (module == "compression.zstd" or module.endswith(".zstd")):
            return True
    return False


def _backing_reader_chain(fileobj: object, limit: int = 64) -> Tuple[List[object], bool]:
    """Unwrap file object backing chains with cycle and depth protection."""
    objects: List[object] = []
    stack = [fileobj]
    seen: Set[int] = set()
    incomplete = False
    while stack:
        obj = stack.pop()
        if id(obj) in seen:
            continue
        if len(objects) >= limit:
            incomplete = True
            break
        seen.add(id(obj))
        objects.append(obj)
        for attr in ("fileobj", "raw", "buffer", "_fp", "_buffer"):
            try:
                child = getattr(obj, attr)
            except AttributeError:
                continue
            except (OSError, ValueError, io.UnsupportedOperation):
                incomplete = True
                continue
            if child is not None and id(child) not in seen:
                stack.append(child)
    return objects, incomplete


def _compression_reader_object(fileobj: object) -> bool:
    """Identify objects that themselves decompress or decompress for tarfile."""
    if _is_tar_compression_wrapper(fileobj):
        return True
    stream_type = getattr(tarfile, "_Stream", None)
    if stream_type is not None and isinstance(fileobj, stream_type):
        if getattr(fileobj, "comptype", "tar") != "tar":
            return True
    for cls in type(fileobj).__mro__:
        module = cls.__module__
        name = cls.__name__
        if (module, name) in {
            ("gzip", "_GzipReader"),
            ("_compression", "DecompressReader"),
        }:
            return True
    return False


def _plain_reader_object(fileobj: object) -> bool:
    """Identify exact non-transforming reader types known to yield plain bytes."""
    if type(fileobj) in {
        io.FileIO,
        io.BytesIO,
        io.BufferedReader,
        io.BufferedRandom,
        _PrefixReplayReader,
        _TarBudgetReader,
    }:
        return True
    stream_type = getattr(tarfile, "_Stream", None)
    if stream_type is not None and type(fileobj) is stream_type:
        return getattr(fileobj, "comptype", "tar") == "tar"
    for name in ("_StreamProxy", "_LowLevelFile"):
        cls = getattr(tarfile, name, None)
        if cls is not None and type(fileobj) is cls:
            return True
    return False


def _tar_stream_is_compressed(fileobj: object, archive: object) -> bool:
    """Return True unless the TAR reader is certainly backed by plain TAR bytes."""
    objects, incomplete = _backing_reader_chain(fileobj)
    if incomplete:
        return True
    if any(_compression_reader_object(obj) for obj in objects):
        return True
    return any(not _plain_reader_object(obj) for obj in objects)


def _require_compressed_size(compressed: bool, compressed_size: Optional[int]) -> None:
    """Fail closed when the compressed backing size is not exactly known."""
    if compressed and compressed_size is None:
        raise PathCageError(
            ErrorCode.COMPRESSION_RATIO,
            "compressed tar input size cannot be determined",
        )


def _check_tar_compression_ratio(
    total_uncompressed: int,
    compressed: bool,
    compressed_size: Optional[int],
    limits: ArchiveLimits,
) -> None:
    """Fail closed when a compressed TAR exceeds the amplification limit."""
    if not compressed or total_uncompressed <= 0:
        return
    _require_compressed_size(compressed, compressed_size)
    if compressed_size is not None and compressed_size <= 0:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar input is empty")
    if total_uncompressed > _compression_ratio_byte_allowance(compressed_size, limits):
        try:
            detail = round(total_uncompressed / compressed_size, 2)
        except OverflowError:
            detail = total_uncompressed // compressed_size
        raise PathCageError(
            ErrorCode.COMPRESSION_RATIO,
            "tar compression ratio is too high",
            detail,
        )


def _limited_tarinfo_class() -> type:
    """Build a TarInfo class that bounds eager metadata reads."""

    class LimitedTarInfo(tarfile.TarInfo):
        def _proc_member(self, tf: tarfile.TarFile) -> tarfile.TarInfo:
            metadata_types = {
                tarfile.GNUTYPE_LONGNAME,
                tarfile.GNUTYPE_LONGLINK,
                tarfile.XHDTYPE,
                tarfile.XGLTYPE,
                tarfile.SOLARIS_XHDTYPE,
            }
            if self.type in metadata_types and (self.size < 0 or self.size > _TAR_METADATA_MAX_BYTES):
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar metadata member is too large", self.name)
            return super()._proc_member(tf)

        def _proc_sparse(self, tf: tarfile.TarFile) -> tarfile.TarInfo:
            """Parse legacy GNU sparse extensions with hard block and entry bounds."""
            try:
                structs, isextended, origsize = self._sparse_structs
                del self._sparse_structs
            except (AttributeError, ValueError) as exc:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse header is invalid", self.name) from exc
            max_blocks = _TAR_METADATA_MAX_BYTES // tarfile.BLOCKSIZE
            blocks = 0
            max_entries = (_TAR_METADATA_MAX_BYTES // tarfile.BLOCKSIZE) * 21 + 4
            while isextended:
                blocks += 1
                if blocks > max_blocks or len(structs) >= max_entries:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse extensions are too large", self.name)
                buf = tf.fileobj.read(tarfile.BLOCKSIZE)
                if len(buf) != tarfile.BLOCKSIZE:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse extension is truncated", self.name)
                pos = 0
                try:
                    for _index in range(21):
                        offset = tarfile.nti(buf[pos:pos + 12])
                        numbytes = tarfile.nti(buf[pos + 12:pos + 24])
                        if offset < 0 or numbytes < 0:
                            raise ValueError("negative sparse entry")
                        if offset and numbytes:
                            structs.append((offset, numbytes))
                        pos += 24
                    isextended = bool(buf[504])
                except (IndexError, ValueError, tarfile.TarError) as exc:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse extension is invalid", self.name) from exc
            clean = []
            for offset, numbytes in structs:
                if offset < 0 or numbytes < 0:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is invalid", self.name)
                clean.append((offset, numbytes))
            self.sparse = clean
            self.offset_data = tf.fileobj.tell()
            tf.offset = self.offset_data + self._block(self.size)
            self.size = origsize
            return self

        def _proc_gnusparse_10(self, next, pax_headers, tf: tarfile.TarFile) -> None:
            """Parse a sparse 1.0 map with byte, entry, and EOF bounds."""
            consumed = 0
            buf = b""

            def read_block() -> bytes:
                nonlocal consumed
                chunk = tf.fileobj.read(tarfile.BLOCKSIZE)
                consumed += len(chunk)
                if consumed > _TAR_METADATA_MAX_BYTES:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is too large", self.name)
                if not chunk:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is truncated", self.name)
                return chunk

            def read_line() -> bytes:
                nonlocal buf
                while b"\n" not in buf:
                    buf += read_block()
                line, buf = buf.split(b"\n", 1)
                return line

            try:
                fields = int(read_line())
            except (TypeError, ValueError) as exc:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is invalid", self.name) from exc
            if fields < 0 or fields > _TAR_METADATA_MAX_BYTES // 4:
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map has too many entries", self.name)
            sparse = []
            while len(sparse) < fields * 2:
                try:
                    value = int(read_line())
                except (TypeError, ValueError) as exc:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is invalid", self.name) from exc
                if value < 0:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar sparse map is invalid", self.name)
                sparse.append(value)
            next.offset_data = tf.fileobj.tell()
            next.sparse = list(zip(sparse[::2], sparse[1::2]))

    return LimitedTarInfo


def _check_tar_member(member: tarfile.TarInfo, limits: ArchiveLimits) -> None:
    """Reject special TAR entries that can create devices, links or pipes."""
    safe_types = tarfile.REGULAR_TYPES + (tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE)
    if member.type not in safe_types:
        raise PathCageError(ErrorCode.UNSUPPORTED_MEMBER, "unsupported tar member type", member.name)
    if member.isdev():
        raise PathCageError(ErrorCode.UNSUPPORTED_MEMBER, "device or FIFO tar member is not allowed", member.name)
    if member.islnk():
        if not limits.allow_links or limits.no_symlinks:
            raise PathCageError(ErrorCode.SYMLINK, "link members are not allowed", member.name)
        raise PathCageError(ErrorCode.UNSUPPORTED_MEMBER, "TAR hardlink members are not supported", member.name)
    if member.issym() and (not limits.allow_links or limits.no_symlinks):
        raise PathCageError(ErrorCode.SYMLINK, "link members are not allowed", member.name)


def _check_link_target(link_name: str, cage: Optional[PathCage], parts: List[str], member_name: str) -> None:
    """Ensure a permitted link target cannot point outside the cage."""
    check_lexical(link_name)
    check_windows_lexical(link_name)
    if os.path.isabs(link_name) or link_name.startswith(("/", "\\")):
        raise PathCageError(ErrorCode.ABSOLUTE_PATH, "link target is absolute", link_name)
    parent_parts = [p for p in parts[:-1] if p not in (".", "..")]
    combined = parent_parts + list(split_components(link_name))
    try:
        _target_for(cage, combined)
    except PathCageError as exc:
        if exc.code == ErrorCode.TRAVERSAL:
            raise PathCageError(ErrorCode.TRAVERSAL, "link target escapes the root", member_name) from exc
        raise


def _member_lexical_target(cage: PathCage, parts: List[str]) -> Path:
    """Return the archive member's lexical path beneath the extraction root."""
    if not parts:
        return Path(cage.root_real)
    return Path(cage.root_real).joinpath(*parts)


def _assert_realpath_contained(cage: PathCage, path: Path, member_name: str) -> Path:
    """Resolve all currently materialized symlinks and require containment."""
    resolved = Path(os.path.realpath(os.fspath(path)))
    if not cage.contains(resolved):
        raise PathCageError(ErrorCode.OUTSIDE_ROOT, "member resolves outside the extraction root", member_name)
    return resolved


class _PathList(List[Path]):
    """An ordered list of paths with a fast check for ones already present."""

    def __init__(self) -> None:
        super().__init__()
        self.keys: Set[str] = set()


def _track_path(paths: List[Path], path: Path) -> None:
    key = os.fspath(path)
    if isinstance(paths, _PathList):
        if key not in paths.keys:
            paths.keys.add(key)
            paths.append(path)
    elif all(os.fspath(existing) != key for existing in paths):
        paths.append(path)


def _lstat_or_absent(path: Path) -> Optional[os.stat_result]:
    """Return lstat data, treating only FileNotFoundError as absence."""
    try:
        return os.lstat(os.fspath(path))
    except FileNotFoundError:
        return None


def _stat_or_absent(path: Path) -> Optional[os.stat_result]:
    """Return stat data, treating only FileNotFoundError as absence."""
    try:
        return os.stat(os.fspath(path))
    except FileNotFoundError:
        return None


class _CreatedOutputs:
    """Filesystem objects and reversible writes from the current extraction pass."""

    def __init__(self, root: Path) -> None:
        self.files: List[Path] = _PathList()
        self.dirs: List[Path] = _PathList()
        self.links: List[Path] = _PathList()
        self._root = Path(root)
        self._restores: List[Tuple[str, Path, object]] = []
        self._prepared_backups: List[Tuple[Path, Path]] = []

    def _backup_candidate(self, path: Path) -> Path:
        return path.parent / ".pypathcage-backup-{0}".format(uuid.uuid4().hex)

    def _remove_backup_file(self, backup: Path, errors: Optional[List[Tuple[str, OSError]]] = None) -> bool:
        backup_name = os.fspath(backup)
        try:
            os.unlink(backup_name)
        except FileNotFoundError:
            return True
        except OSError as exc:
            if errors is not None:
                errors.append((backup_name, exc))
            return False
        return True

    def _drop_prepared_backup(
        self,
        path: Path,
        backup: Path,
        errors: Optional[List[Tuple[str, OSError]]] = None,
    ) -> bool:
        entry = (path, backup)
        if not self._remove_backup_file(backup, errors):
            return False
        if entry in self._prepared_backups:
            self._prepared_backups.remove(entry)
        return True

    def _backup_existing_path(self, path: Path) -> Path:
        """Create a verified same-inode sibling backup or fail closed."""
        source = os.fspath(path)
        try:
            original = os.lstat(source)
            original_target = os.readlink(source) if stat.S_ISLNK(original.st_mode) else None
        except OSError as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot inspect replacement destination", source) from exc
        for _ in range(100):
            backup = self._backup_candidate(path)
            backup_name = os.fspath(backup)
            try:
                os.link(source, backup_name, follow_symlinks=False)
            except FileExistsError:
                continue
            except (NotImplementedError, OSError, ValueError) as exc:
                raise PathCageError(
                    ErrorCode.INVALID_ARCHIVE,
                    "cannot create a faithful backup before replacement",
                    source,
                ) from exc
            self._prepared_backups.append((path, backup))
            try:
                copied = os.lstat(backup_name)
                faithful = (
                    copied.st_dev == original.st_dev
                    and copied.st_ino == original.st_ino
                    and stat.S_IFMT(copied.st_mode) == stat.S_IFMT(original.st_mode)
                )
                if faithful and original_target is not None:
                    faithful = stat.S_ISLNK(copied.st_mode) and os.readlink(backup_name) == original_target
            except OSError as exc:
                self._drop_prepared_backup(path, backup)
                raise PathCageError(
                    ErrorCode.INVALID_ARCHIVE,
                    "cannot verify a faithful backup before replacement",
                    source,
                ) from exc
            if not faithful:
                self._drop_prepared_backup(path, backup)
                raise PathCageError(
                    ErrorCode.INVALID_ARCHIVE,
                    "replacement backup is not faithful",
                    source,
                )
            return backup
        raise PathCageError(
            ErrorCode.INVALID_ARCHIVE,
            "cannot allocate a faithful backup before replacement",
            source,
        )

    def prepare_path_replacement(self, path: Path) -> Optional[Path]:
        """Prepare a faithful backup without recording a publication yet."""
        source = os.fspath(path)
        try:
            os.lstat(source)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot inspect replacement destination", source) from exc
        return self._backup_existing_path(path)

    def discard_prepared_backup(self, path: Path, backup: Optional[Path]) -> None:
        """Remove an unpublished backup after a failed atomic publication."""
        if backup is None:
            return
        self._drop_prepared_backup(path, backup)

    def record_published_replacement(self, path: Path, backup: Optional[Path]) -> None:
        """Journal a backup only after the replacement has been published."""
        if backup is None:
            self._restores.append(("missing", path, None))
            return
        entry = (path, backup)
        if entry in self._prepared_backups:
            self._prepared_backups.remove(entry)
        self._restores.append(("backup", path, backup))

    def rollback(self) -> None:
        """Undo recorded writes in reverse order, then remove new empty directories."""
        errors: List[Tuple[str, OSError]] = []
        for kind, path, payload in reversed(self._restores):
            target = os.fspath(path)
            try:
                if kind == "backup":
                    _replace_backup_over_windows_directory_link(payload, target)
                else:
                    try:
                        target_state = _lstat_or_absent(path)
                    except OSError as exc:
                        errors.append((target, exc))
                        continue
                    if target_state is not None:
                        if stat.S_ISDIR(target_state.st_mode):
                            raise IsADirectoryError(target)
                        os.unlink(target)
            except OSError as exc:
                errors.append((target, exc))
        for path, backup in list(self._prepared_backups):
            self._drop_prepared_backup(path, backup, errors)
        for dir_path in reversed(self.dirs):
            try:
                dir_state = _lstat_or_absent(dir_path)
                if dir_state is not None and stat.S_ISDIR(dir_state.st_mode):
                    os.rmdir(dir_path)
            except OSError as exc:
                errors.append((os.fspath(dir_path), exc))
        if errors:
            first_path, first_error = errors[0]
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "extraction rollback failed", first_path) from first_error
        self.cleanup()

    def cleanup(self) -> None:
        """Remove backup files once writes are committed or rolled back."""
        for path, backup in list(self._prepared_backups):
            self._drop_prepared_backup(path, backup)
        for kind, _path, payload in self._restores:
            if kind != "backup":
                continue
            backup = os.fspath(payload)
            try:
                os.unlink(backup)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _mkdir_tracked(
    cage: PathCage,
    path: Path,
    member_name: str,
    created_dirs: Optional[List[Path]],
) -> None:
    """Create a directory chain and remember only directories newly created."""
    real_path = Path(os.path.realpath(os.fspath(path)))
    try:
        real_state = _lstat_or_absent(real_path)
        if real_state is not None:
            followed_state = _stat_or_absent(real_path)
            if followed_state is not None and stat.S_ISDIR(followed_state.st_mode):
                return
    except OSError as exc:
        raise _fs_error(exc, member_name) from exc
    if real_state is not None:
        try:
            os.mkdir(os.fspath(real_path))
        except OSError as exc:
            raise _fs_error(exc, member_name) from exc
        if created_dirs is not None:
            _track_path(created_dirs, real_path)
        return
    missing: List[Path] = []
    probe = real_path
    while True:
        try:
            probe_state = _lstat_or_absent(probe)
        except OSError as exc:
            raise _fs_error(exc, member_name) from exc
        if probe_state is not None:
            break
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    missing.reverse()
    for component in missing:
        created = False
        try:
            os.mkdir(os.fspath(component))
            created = True
        except FileExistsError as exc:
            try:
                component_state = _stat_or_absent(component)
            except OSError as stat_exc:
                raise _fs_error(stat_exc, member_name) from stat_exc
            if component_state is None or not stat.S_ISDIR(component_state.st_mode):
                raise _fs_error(exc, member_name) from exc
        except OSError as exc:
            raise _fs_error(exc, member_name) from exc
        if created and created_dirs is not None:
            _track_path(created_dirs, Path(os.path.realpath(os.fspath(component))))


def _prepare_member_parent(
    cage: PathCage,
    target: Path,
    parts: List[str],
    member_name: str,
    created_dirs: Optional[List[Path]] = None,
) -> Path:
    """Create a member parent only after its real resolution is contained."""
    if not parts:
        return Path(cage.root_real)
    parent = target.parent
    _assert_realpath_contained(cage, parent, member_name)
    _mkdir_tracked(cage, parent, member_name, created_dirs)
    return _assert_realpath_contained(cage, parent, member_name)


class _TarBudgetMonitor:
    """High-water offset monitor over the decompressed TAR byte stream."""

    def __init__(
        self,
        tf: tarfile.TarFile,
        limits: ArchiveLimits,
        compressed: bool,
        compressed_size: Optional[int],
        start_position: int = 0,
    ) -> None:
        self.tf = tf
        self.limits = limits
        self.compressed = compressed
        self.compressed_size = compressed_size
        self.start_position = max(0, start_position)
        self.highwater = self.start_position

    def _position(self) -> Optional[int]:
        stream_type = getattr(tarfile, "_Stream", None)
        try:
            if stream_type is not None and isinstance(self.tf.fileobj, stream_type):
                position = getattr(self.tf.fileobj, "pos", None)
                return int(position) if position is not None else None
            return int(self.tf.fileobj.tell())
        except (AttributeError, OSError, ValueError, TypeError, io.UnsupportedOperation):
            return None

    def update(self) -> None:
        position = self._position()
        if position is None:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "tar stream position cannot be monitored")
        if position > self.highwater:
            self.highwater = position
        consumed = max(0, self.highwater - self.start_position)
        if consumed > self.limits.max_total_bytes:
            raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "tar stream exceeds the total uncompressed limit", consumed)
        _check_tar_compression_ratio(consumed, self.compressed, self.compressed_size, self.limits)


def _drain_guarded_tar_stream(tf: tarfile.TarFile, monitor: _TarBudgetMonitor) -> None:
    """Drain unread decoded bytes through the guarded reader until true EOF."""
    while True:
        try:
            chunk = tf.fileobj.read(_CHUNK)
        except PathCageError:
            raise
        except (
            tarfile.TarError,
            AttributeError,
            OSError,
            EOFError,
            ValueError,
            lzma.LZMAError,
            io.UnsupportedOperation,
        ) as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot drain tar archive", str(exc)) from exc
        if chunk is None:
            raise PathCageError(
                ErrorCode.INVALID_ARCHIVE,
                "nonblocking tar stream cannot be drained reliably",
            )
        if not chunk:
            break
        monitor.update()
    monitor.update()


def _scan_tar_members(
    tf: tarfile.TarFile,
    limits: ArchiveLimits,
    cage: Optional[PathCage],
    compressed: bool,
    compressed_size: Optional[int],
    handler=None,
    monitor: Optional[_TarBudgetMonitor] = None,
) -> Tuple[List[Tuple[tarfile.TarInfo, List[str]]], int, List[str], int, int, int]:
    """Validate TAR member headers incrementally as they arrive."""
    entries: List[Tuple[tarfile.TarInfo, List[str]]] = []
    seen: Set[str] = set()
    regular = dirs = links = 0
    total = 0
    names: List[str] = []
    try:
        if monitor is not None:
            monitor.update()
        for member in tf:
            if monitor is not None:
                monitor.update()
            if len(entries) >= limits.max_files:
                raise PathCageError(ErrorCode.FILE_COUNT, "archive has too many members", limits.max_files + 1)
            parts = _check_name(member.name, cage)
            _target_for(cage, parts)
            _check_tar_member(member, limits)
            if not parts and not member.isdir():
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has no usable path", member.name)
            if member.issym():
                _check_link_target(member.linkname, cage, parts, member.name)
            key = "/".join(parts)
            if key:
                _register_name(key, seen, member.name)
            names.append(member.name)
            if member.isfile():
                if member.size < 0:
                    raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has a negative size", member.name)
                if member.size > limits.max_file_bytes:
                    raise PathCageError(
                        ErrorCode.FILE_TOO_LARGE, "member exceeds the single-file limit", member.name
                    )
                total += member.size
                if total > limits.max_total_bytes:
                    raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "archive exceeds the total uncompressed limit", total)
                _check_tar_compression_ratio(total, compressed, compressed_size, limits)
            entries.append((member, parts))
            if member.isdir():
                dirs += 1
            elif member.issym() or member.islnk():
                links += 1
            else:
                regular += 1
            if handler is not None:
                handler(member, parts)
            if monitor is not None:
                monitor.update()
        if monitor is not None:
            monitor.update()
    except PathCageError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar archive", str(exc)) from exc
    return entries, total, names, regular, dirs, links


def _fs_error(exc: OSError, label: str) -> PathCageError:
    """Translate a filesystem failure while extracting into a typed error."""
    if isinstance(exc, PermissionError):
        return PathCageError(ErrorCode.PERMISSION_DENIED, "permission denied while extracting member", label)
    return PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot write archive member", label)


def _stage_symlink(parent: Path, target: str) -> Path:
    """Create a symlink at an unused sibling path for one atomic rename."""
    for _ in range(100):
        staged = parent / ".pypathcage-stage-{0}".format(uuid.uuid4().hex)
        try:
            target_is_directory = os.path.isdir(os.path.join(os.fspath(parent), target))
            os.symlink(target, os.fspath(staged), target_is_directory=target_is_directory)
            return staged
        except FileExistsError:
            continue
    raise FileExistsError("could not allocate a symlink staging path")


def _extract_tar_member(
    tf: tarfile.TarFile,
    cage: PathCage,
    member: tarfile.TarInfo,
    parts: List[str],
    limits: ArchiveLimits,
    created: _CreatedOutputs,
) -> int:
    """Write one validated TAR member and return its real regular-file byte count."""
    target = _member_lexical_target(cage, parts)
    parent_real = _prepare_member_parent(cage, target, parts, member.name, created.dirs)
    if member.isdir():
        _assert_realpath_contained(cage, target, member.name)
        _mkdir_tracked(cage, target, member.name, created.dirs)
        _assert_realpath_contained(cage, target, member.name)
        return 0
    if member.islnk():
        raise PathCageError(ErrorCode.UNSUPPORTED_MEMBER, "TAR hardlink members are not supported", member.name)
    if member.issym():
        # Links only reach here when explicitly allowed by the caller.
        link_target = member.linkname
        if os.path.isabs(link_target):
            raise PathCageError(ErrorCode.ABSOLUTE_PATH, "link target is absolute", member.name)
        _check_link_target(link_target, cage, parts, member.name)
        effective_target = Path(os.path.realpath(os.path.join(os.fspath(parent_real), link_target)))
        if not cage.contains(effective_target):
            raise PathCageError(ErrorCode.TRAVERSAL, "link target escapes the root", member.name)
        link_path = Path(os.path.join(os.fspath(parent_real), parts[-1]))
        staged_link = None
        try:
            link_state = _lstat_or_absent(link_path)
            if link_state is not None and not (
                stat.S_ISLNK(link_state.st_mode) or stat.S_ISREG(link_state.st_mode)
            ):
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "link destination is not replaceable", member.name)
            if os.name == "nt":
                # Windows cannot follow a link whose target is written with "/".
                link_target = link_target.replace("/", "\\")
            staged_link = _stage_symlink(parent_real, link_target)
            prepared_backup = created.prepare_path_replacement(link_path)
            try:
                os.replace(os.fspath(staged_link), os.fspath(link_path))
            except BaseException:
                created.discard_prepared_backup(link_path, prepared_backup)
                raise
            created.record_published_replacement(link_path, prepared_backup)
            staged_link = None
        except PathCageError:
            raise
        except OSError as exc:
            raise _fs_error(exc, member.name) from exc
        finally:
            if staged_link is not None:
                try:
                    os.unlink(os.fspath(staged_link))
                except OSError:
                    pass
        _assert_realpath_contained(cage, target, member.name)
        _track_path(created.links, link_path)
        return 0
    if not member.isfile():
        # GNUTYPE_LONGNAME and similar metadata entries are handled by
        # tarfile itself; anything left is an unsupported special type.
        return 0
    real_target = _assert_realpath_contained(cage, target, member.name)
    try:
        source = tf.extractfile(member)
        if source is None:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar member", member.name)
        destination_stat = None
        destination_lstat = _lstat_or_absent(real_target)
        if destination_lstat is not None:
            destination_stat = _stat_or_absent(real_target)
            if destination_stat is None or not stat.S_ISREG(destination_stat.st_mode):
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "member destination is not a regular file", member.name)
        temp_name = None
        try:
            with source:
                sink, temp_name = _open_staged(real_target.parent)
                with sink:
                    written = _write_stream(
                        source, sink, limit=limits.max_file_bytes, label=member.name, declared=member.size
                    )
            _keep_mode(temp_name, destination_stat)
            prepared_backup = created.prepare_path_replacement(real_target)
            target_preexisting = prepared_backup is not None
            try:
                os.replace(temp_name, os.fspath(real_target))
            except BaseException:
                created.discard_prepared_backup(real_target, prepared_backup)
                raise
            created.record_published_replacement(real_target, prepared_backup)
            temp_name = None
        finally:
            if temp_name is not None:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
    except PathCageError:
        raise
    except OSError as exc:
        raise _fs_error(exc, member.name) from exc
    except Exception as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot extract archive member", member.name) from exc
    _assert_realpath_contained(cage, target, member.name)
    if written != member.size:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member is truncated", member.name)
    if not target_preexisting:
        _track_path(created.files, real_target)
    return written


def _replace_backup_over_windows_directory_link(backup: object, target: str) -> None:
    """Restore a backup, crossing Windows' file-to-directory-link rename boundary."""
    try:
        os.replace(os.fspath(backup), target)
    except PermissionError as first_error:
        if os.name != "nt":
            raise
        try:
            target_state = os.lstat(target)
        except OSError:
            raise first_error
        if not stat.S_ISLNK(target_state.st_mode):
            raise first_error
        try:
            os.rmdir(target)
        except OSError:
            raise first_error
        os.replace(os.fspath(backup), target)


def _rollback_created_outputs(created: _CreatedOutputs) -> None:
    """Best-effort restoration of every filesystem write made in this pass."""
    created.rollback()


def _portable_link_path_contained(cage: PathCage, link_path: Path) -> bool:
    """Resolve a symlink chain with portable symlink-before-dotdot semantics."""
    root = Path(cage.root_real)
    relative = os.path.relpath(os.fspath(link_path), os.fspath(root))
    relative_parts = list(split_components(relative))
    if not relative_parts or relative_parts[0] == "..":
        return False
    queue = relative_parts
    current: List[str] = []
    expansions = 0
    while queue:
        part = queue.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not current:
                return False
            current.pop()
            continue
        current.append(part)
        candidate = root.joinpath(*current)
        try:
            if not os.path.islink(os.fspath(candidate)):
                continue
            target = os.readlink(os.fspath(candidate))
        except OSError:
            return False
        if os.path.isabs(target) or target.startswith(("/", "\\")):
            return False
        expansions += 1
        if expansions > 100:
            return False
        current.pop()
        queue = list(split_components(target)) + queue
    return True


def _validate_created_links(cage: PathCage, created_links: List[Path]) -> None:
    """Revalidate the final materialized symlink graph before success."""
    escaped = False
    for link_path in created_links:
        try:
            link_state = _lstat_or_absent(link_path)
        except OSError as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot inspect final symlink", os.fspath(link_path)) from exc
        if link_state is None or not stat.S_ISLNK(link_state.st_mode):
            continue
        resolved = Path(os.path.realpath(os.fspath(link_path)))
        # POSIX realpath already follows a link before applying "..".  Windows
        # normalizes ".." first, so only Windows needs the portable graph walk.
        if not cage.contains(resolved) or (os.name == "nt" and not _portable_link_path_contained(cage, link_path)):
            escaped = True
            break
    if escaped:
        raise PathCageError(ErrorCode.TRAVERSAL, "final link target escapes the root", os.fspath(link_path))


def _extract_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    target: Path,
    limits: ArchiveLimits,
) -> int:
    """Write one validated ZIP member, leaving nothing behind on failure."""
    if _zip_is_dir(info):
        try:
            target.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise _fs_error(exc, info.filename) from exc
        return 0
    # Write next to the target and rename at the end, so a damaged member can
    # never truncate or delete a file that was already there.
    staged = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r") as source:
            sink, staged = _open_staged(target.parent)
            with sink:
                written = _write_stream(
                    source, sink, limit=limits.max_file_bytes, label=info.filename, declared=info.file_size
                )
        _check_zip_ratio(info, written, limits)
        _keep_mode(staged, _stat_or_absent(target))
        os.replace(staged, os.fspath(target))
        staged = None
        return written
    except PathCageError:
        raise
    except OSError as exc:
        raise _fs_error(exc, info.filename) from exc
    except Exception as exc:
        # Encrypted members, unsupported compression methods, CRC failures
        # and truncated streams must never escape as raw implementation
        # exceptions from a hostile archive.
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot extract archive member", info.filename) from exc
    finally:
        if staged is not None:
            try:
                os.unlink(staged)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# ZIP
# ---------------------------------------------------------------------------


def inspect_zip(
    archive: Union[PathLike, IO[bytes], zipfile.ZipFile],
    *,
    root: Optional[PathLike] = None,
    limits: ArchiveLimits = DEFAULT_LIMITS,
) -> ArchiveReport:
    """Validate a ZIP archive without extracting it."""
    owns = False
    zf: zipfile.ZipFile
    if isinstance(archive, zipfile.ZipFile):
        zf = archive
    else:
        zf = _open_zip(archive)
        owns = True
    try:
        # Without a root there is no destination, so nothing on disk is consulted.
        cage = None if root is None else PathCage(root)
        infos = zf.infolist()
        if len(infos) > limits.max_files:
            raise PathCageError(ErrorCode.FILE_COUNT, "archive has too many members", len(infos))

        seen: Set[str] = set()
        folders: Set[str] = set()
        files: Set[str] = set()
        regular = dirs = links = 0
        total = 0
        names: List[str] = []
        for info in infos:
            _check_zip_nul(info)
            parts = _check_name(info.filename, cage)
            _target_for(cage, parts)
            _check_zip_member(info)
            if not parts and not _zip_is_dir(info):
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has no usable path", info.filename)
            key = "/".join(parts)
            if key:
                _register_zip_name(info, key, seen, folders, files)
            names.append(info.filename)
            if info.file_size > limits.max_file_bytes:
                raise PathCageError(ErrorCode.FILE_TOO_LARGE, "member header exceeds the single-file limit", info.filename)
            total += info.file_size
            if total > limits.max_total_bytes:
                raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "archive exceeds the total uncompressed limit", total)
            _check_zip_ratio(info, info.file_size, limits)
            if _zip_is_dir(info):
                dirs += 1
            else:
                regular += 1
        _check_zip_tree(folders, files)
        return ArchiveReport("zip", len(infos), regular, dirs, links, total, names)
    finally:
        if owns:
            zf.close()


def safe_extract_zip(
    archive: Union[PathLike, IO[bytes], zipfile.ZipFile],
    destination: PathLike,
    *,
    limits: ArchiveLimits = DEFAULT_LIMITS,
) -> ArchiveReport:
    """Validate and extract ``archive`` into ``destination`` safely."""
    owns = False
    zf: zipfile.ZipFile
    if isinstance(archive, zipfile.ZipFile):
        zf = archive
    else:
        zf = _open_zip(archive)
        owns = True
    try:
        cage = PathCage(destination)
        infos = zf.infolist()
        if len(infos) > limits.max_files:
            raise PathCageError(ErrorCode.FILE_COUNT, "archive has too many members", len(infos))

        seen: Set[str] = set()
        folders: Set[str] = set()
        files: Set[str] = set()
        regular = dirs = links = 0
        total = 0
        names: List[str] = []
        planned: List[Tuple[zipfile.ZipInfo, Path]] = []
        for info in infos:
            _check_zip_nul(info)
            parts = _check_name(info.filename, cage)
            target = _target_for(cage, parts)
            _check_zip_member(info)
            if not parts and not _zip_is_dir(info):
                raise PathCageError(ErrorCode.INVALID_ARCHIVE, "archive member has no usable path", info.filename)
            key = "/".join(parts)
            if key:
                _register_zip_name(info, key, seen, folders, files)
            names.append(info.filename)
            if info.file_size > limits.max_file_bytes:
                raise PathCageError(ErrorCode.FILE_TOO_LARGE, "member header exceeds the single-file limit", info.filename)
            total += info.file_size
            if total > limits.max_total_bytes:
                raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "archive exceeds the total uncompressed limit", total)
            _check_zip_ratio(info, info.file_size, limits)
            planned.append((info, target))
            if _zip_is_dir(info):
                dirs += 1
            else:
                regular += 1

        _check_zip_tree(folders, files)
        for info, target in planned:
            written = _extract_zip_member(zf, info, target, limits)
            if _zip_is_dir(info):
                continue
            total = total - info.file_size + written
            if total > limits.max_total_bytes:
                raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "archive exceeds the total uncompressed limit", total)
        return ArchiveReport("zip", len(infos), regular, dirs, links, total, names)
    finally:
        if owns:
            zf.close()


# ---------------------------------------------------------------------------
# TAR
# ---------------------------------------------------------------------------



def _archive_stream_position(archive: object) -> Optional[int]:
    """Return a file-like archive's starting position when it exposes one."""
    if isinstance(archive, (str, bytes, os.PathLike)):
        return None
    try:
        return int(archive.tell())
    except (AttributeError, OSError, ValueError, TypeError, io.UnsupportedOperation):
        return None


def _rewind_archive_input(archive: object, position: Optional[int]) -> None:
    """Rewind a seekable compressed input for the write pass after validation."""
    if position is None:
        return
    try:
        archive.seek(position, os.SEEK_SET)
    except (AttributeError, OSError, ValueError, TypeError, io.UnsupportedOperation) as exc:
        raise PathCageError(ErrorCode.INVALID_ARCHIVE, "compressed tar input cannot be rewound") from exc


def inspect_tar(
    archive: Union[PathLike, IO[bytes]],
    *,
    root: Optional[PathLike] = None,
    limits: ArchiveLimits = DEFAULT_LIMITS,
) -> ArchiveReport:
    """Validate a TAR archive without extracting it."""
    owns = False
    tf: tarfile.TarFile
    prepared: Optional[_PreparedTarInput] = None
    if isinstance(archive, tarfile.TarFile):
        raise PathCageError(
            ErrorCode.INVALID_ARCHIVE,
            "already-open tar archives are not accepted because their first metadata block was parsed without the guard",
        )
    else:
        try:
            tf, prepared = _open_checked_tar(archive, limits, tarinfo=_limited_tarinfo_class())
        except PathCageError:
            raise
        except tarfile.TarError as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar archive", str(exc)) from exc
        except (AttributeError, OSError, EOFError, ValueError, lzma.LZMAError, io.UnsupportedOperation) as exc:
            raise PathCageError(ErrorCode.INVALID_ARCHIVE, "cannot read tar archive", str(exc)) from exc
        owns = True
    try:
        cage = None if root is None else PathCage(root, no_symlinks=limits.no_symlinks)
        compressed, compressed_size = prepared.compressed, prepared.compressed_size
        _require_compressed_size(compressed, compressed_size)
        monitor = _TarBudgetMonitor(
            tf,
            limits,
            compressed,
            compressed_size,
            0,
        )
        entries, total, names, regular, dirs, links = _scan_tar_members(
            tf, limits, cage, compressed, compressed_size, monitor=monitor
        )
        _drain_guarded_tar_stream(tf, monitor)
        return ArchiveReport("tar", len(entries), regular, dirs, links, total, names)
    finally:
        if owns:
            tf.close()
        if prepared is not None:
            prepared.close()


def safe_extract_tar(
    archive: Union[PathLike, IO[bytes]],
    destination: PathLike,
    *,
    limits: ArchiveLimits = DEFAULT_LIMITS,
) -> ArchiveReport:
    """Validate and extract ``archive`` into ``destination`` safely."""
    owns = False
    tf: tarfile.TarFile
    prepared: Optional[_PreparedTarInput] = None
    archive_position = _archive_stream_position(archive)
    if isinstance(archive, tarfile.TarFile):
        raise PathCageError(
            ErrorCode.INVALID_ARCHIVE,
            "already-open tar archives are not accepted because their first metadata block was parsed without the guard",
        )
    else:
        tf, prepared = _open_guarded_tar(archive, limits)
        owns = True
    try:
        cage = PathCage(destination, no_symlinks=limits.no_symlinks)
        compressed, compressed_size = prepared.compressed, prepared.compressed_size
        _require_compressed_size(compressed, compressed_size)
        created = _CreatedOutputs(Path(cage.root_real))
        written_total = 0

        def extract_one(member: tarfile.TarInfo, parts: List[str]) -> None:
            nonlocal written_total
            written = _extract_tar_member(tf, cage, member, parts, limits, created)
            if not member.isfile():
                return
            written_total += written
            if written_total > limits.max_total_bytes:
                raise PathCageError(ErrorCode.TOTAL_TOO_LARGE, "archive exceeds the total uncompressed limit", written_total)
            _check_tar_compression_ratio(written_total, compressed, compressed_size, limits)

        def new_monitor() -> _TarBudgetMonitor:
            return _TarBudgetMonitor(
                tf,
                limits,
                compressed,
                compressed_size,
                0,
            )

        stream_type = getattr(tarfile, "_Stream", None)

        def is_streaming() -> bool:
            return stream_type is not None and isinstance(tf.fileobj, stream_type)

        try:
            if compressed:
                entries, total, names, regular, dirs, links = _scan_tar_members(
                    tf, limits, cage, compressed, compressed_size, monitor=new_monitor()
                )
                tf.close()
                prepared.close()
                _rewind_archive_input(archive, archive_position)
                tf, prepared = _open_guarded_tar(archive, limits)
                compressed, compressed_size = prepared.compressed, prepared.compressed_size
                extract_monitor = new_monitor()
                entries, total, names, regular, dirs, links = _scan_tar_members(
                    tf,
                    limits,
                    cage,
                    compressed,
                    compressed_size,
                    handler=extract_one,
                    monitor=extract_monitor,
                )
                _drain_guarded_tar_stream(tf, extract_monitor)
            elif is_streaming():
                stream_monitor = new_monitor()
                entries, total, names, regular, dirs, links = _scan_tar_members(
                    tf,
                    limits,
                    cage,
                    compressed,
                    compressed_size,
                    handler=extract_one,
                    monitor=stream_monitor,
                )
                _drain_guarded_tar_stream(tf, stream_monitor)
            else:
                validation_monitor = new_monitor()
                entries, total, names, regular, dirs, links = _scan_tar_members(
                    tf, limits, cage, compressed, compressed_size, monitor=validation_monitor
                )
                _drain_guarded_tar_stream(tf, validation_monitor)
                for member, parts in entries:
                    extract_one(member, parts)
            _validate_created_links(cage, created.links)
        except Exception:
            _rollback_created_outputs(created)
            raise
        created.cleanup()
        return ArchiveReport("tar", len(entries), regular, dirs, links, written_total, names)
    finally:
        if owns:
            tf.close()
        if prepared is not None:
            prepared.close()


__all__ = [
    "ArchiveLimits",
    "ArchiveReport",
    "DEFAULT_LIMITS",
    "inspect_zip",
    "inspect_tar",
    "safe_extract_zip",
    "safe_extract_tar",
]

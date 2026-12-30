"""Path containment primitives built on :func:`os.path.realpath`."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Union

from ._text import (
    _BIDI_OVERRIDES,
    _CONFUSABLES,
    check_lexical,
    check_windows_lexical,
    decode_percent_layers,
    folds_to_path_syntax,
    is_safe_component,
    split_components,
)
from .errors import ErrorCode, PathCageError

PathLike = Union[str, "os.PathLike[str]"]

_SEPARATOR_RE = re.compile(r"[\\/]+")


def _is_absolute_path(value: str) -> bool:
    """True for host absolute paths and rooted paths in either separator spelling."""
    return os.path.isabs(value) or (os.name == "nt" and value.startswith(("/", "\\")))


def _comparable_real_path(value: str) -> str:
    """Fold drive-letter extended-length Windows results for comparison."""
    if os.name == "nt":
        if value.startswith("\\\\?\\UNC\\"):
            value = "\\\\" + value[8:]
        elif value.startswith("\\\\?\\") and len(value) > 6 and value[4].isalpha() and value[5] == ":":
            value = value[4:]
    return os.path.normcase(value)

# Common filesystems store at most this many bytes per file name.
_MAX_NAME_BYTES = 255


def _as_text(path: PathLike) -> str:
    text = os.fspath(path)
    if isinstance(text, bytes):
        raise PathCageError(ErrorCode.EMPTY_PATH, "bytes paths are not supported")
    if any(0xD800 <= ord(ch) <= 0xDFFF and not 0xDC80 <= ord(ch) <= 0xDCFF for ch in text):
        raise PathCageError(ErrorCode.CONTROL_CHARACTER, "path contains a character that cannot be encoded")
    try:
        os.fsencode(text)
    except UnicodeEncodeError:
        raise PathCageError(ErrorCode.CONTROL_CHARACTER, "path contains a character that cannot be encoded") from None
    return text


def _tail_for_name_checks(candidate: str, relative: Optional[str], pathmod=os.path) -> str:
    """Return the part of an absolute candidate that the name rules apply to.

    That is the part below the root when it is known.  Otherwise it is the
    whole path without its drive letter, because every absolute Windows path
    has one.  UNC and device prefixes stay so they are still rejected.
    """
    if relative is not None:
        return relative
    drive, tail = pathmod.splitdrive(candidate)
    if len(drive) == 2 and drive[1] == ":":
        return tail.lstrip("\\/")
    return candidate


@dataclass
class PathCage:
    """A root directory that all paths must stay inside.

    ``no_symlinks=True`` (the default) rejects any symlink encountered while
    resolving a candidate, including a symlinked ancestor of a path that does
    not itself exist yet.  ``no_symlinks=False`` still guarantees containment:
    the resolved real path must be the root itself or below it.
    """

    root: Path
    no_symlinks: bool = True
    allow_absolute: bool = False
    decode_check: bool = False
    _root_real: str = field(init=False, repr=False)
    _root_alias: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        if not self.root.exists():
            raise PathCageError(ErrorCode.MISSING_MEMBER, "cage root does not exist", str(self.root))
        if not self.root.is_dir():
            raise PathCageError(ErrorCode.NOT_A_DIRECTORY, "cage root is not a directory", str(self.root))
        self._root_alias = os.path.abspath(os.fspath(self.root))
        self._root_real = os.path.realpath(self._root_alias)

    @property
    def root_real(self) -> str:
        """The fully resolved root path."""
        return self._root_real

    def resolve(self, candidate: PathLike) -> Path:
        """Resolve ``candidate`` inside the cage and return its real path.

        The candidate is first validated lexically and (unless
        ``allow_absolute`` is set) required to be relative.  Every existing
        prefix is then checked for symlinks before containment is checked.
        """
        candidate_str = _as_text(candidate)
        if self.allow_absolute and _is_absolute_path(candidate_str):
            return self._resolve_absolute(candidate_str)
        check_lexical(candidate_str)
        check_windows_lexical(candidate_str)
        if self.decode_check:
            decode_percent_layers(candidate_str, candidate_str, inspect=True)
        if _is_absolute_path(candidate_str):
            raise PathCageError(ErrorCode.ABSOLUTE_PATH, "absolute paths are not allowed", candidate_str)

        parts = list(split_components(candidate_str))
        stack: List[str] = []
        for part in parts:
            if part == "..":
                if not stack:
                    raise PathCageError(ErrorCode.TRAVERSAL, "path escapes the cage root", candidate_str)
                stack.pop()
            elif part != ".":
                stack.append(part)

        # Walk every ancestor of the joined path so symlinks in a not-yet
        # existing tail cannot hide behind a symlinked parent directory.
        if self.no_symlinks:
            probe = self._root_real
            for part in stack:
                probe = os.path.join(probe, part)
                if os.path.islink(probe):
                    raise PathCageError(ErrorCode.SYMLINK, "symlink components are not allowed", probe)

        joined = os.path.join(self._root_real, *stack) if stack else self._root_real
        resolved = os.path.realpath(joined)
        if not self.contains(resolved):
            raise PathCageError(ErrorCode.OUTSIDE_ROOT, "resolved path escapes the cage root", resolved)
        return Path(resolved)

    def _resolve_absolute(self, candidate: str) -> Path:
        tail = _tail_for_name_checks(candidate, self._relative_to_root(candidate))
        if tail:
            check_lexical(tail)
            check_windows_lexical(tail)
            if self.decode_check:
                decode_percent_layers(tail, candidate, inspect=True)
        resolved = os.path.realpath(candidate)
        if not self.contains(resolved):
            raise PathCageError(ErrorCode.OUTSIDE_ROOT, "absolute path escapes the cage root", candidate)
        if self.no_symlinks:
            # realpath alone would silently follow a symlink that stays
            # inside the root.  The no_symlinks contract covers absolute
            # candidates too, so probe the chain when the candidate is
            # expressed through the root path or its real path.
            self._reject_symlink_chain(candidate, resolved)
        return Path(resolved)

    def _reject_symlink_chain(self, candidate: str, resolved: str) -> None:
        """Reject symlinks below the root for an absolute candidate path."""
        if os.name == "nt":
            candidate_parts = list(split_components(candidate))
            for alias in (self._root_alias, self._root_real):
                alias_parts = list(split_components(os.path.normpath(alias)))
                if len(candidate_parts) < len(alias_parts) or not all(
                    os.path.normcase(candidate_parts[index]) == os.path.normcase(alias_part)
                    for index, alias_part in enumerate(alias_parts)
                ):
                    continue
                stack: List[str] = []
                for part in candidate_parts[len(alias_parts) :]:
                    if part in ("", "."):
                        continue
                    if part == "..":
                        if stack:
                            stack.pop()
                        continue
                    stack.append(part)
                    probe = os.path.join(self._root_real, *stack)
                    if os.path.islink(probe):
                        raise PathCageError(ErrorCode.SYMLINK, "symlink components are not allowed", probe)
                break
        relative = self._relative_to_root(candidate)
        if relative is None:
            relative = os.path.relpath(resolved, self._root_real)
        probe = self._root_real
        for part in relative.split(os.sep):
            if part in ("", "."):
                continue
            probe = os.path.join(probe, part)
            if os.path.islink(probe):
                raise PathCageError(ErrorCode.SYMLINK, "symlink components are not allowed", probe)
        # Windows normalizes "link/../x" before following the link, so the
        # spelling can hide a symlink there.  POSIX realpath already shows
        # the different result.  Every normalized part was probed above, so
        # probe needs no second realpath here.
        if ".." in split_components(candidate) and os.path.normcase(probe) != os.path.normcase(resolved):
            raise PathCageError(ErrorCode.SYMLINK, "symlink components are not allowed", candidate)

    def _relative_to_root(self, candidate: str) -> Optional[str]:
        """Return ``candidate`` relative to the root when it is spelled that way.

        Both the caller supplied root path and its realpath are accepted so a
        root reached through ``/tmp`` style aliases still gets probed.
        """
        normalized = os.path.normpath(candidate)
        folded_normalized = os.path.normcase(normalized)
        for alias in (self._root_alias, self._root_real):
            alias = os.path.normpath(alias)
            folded_alias = os.path.normcase(alias)
            if folded_normalized == folded_alias:
                return ""
            if folded_normalized.startswith(folded_alias + os.sep):
                return normalized[len(alias) + 1 :]
        return None

    def contains(self, path: PathLike) -> bool:
        """True when ``path`` (realpath-ed) is the root or lies below it."""
        resolved = _comparable_real_path(os.path.realpath(os.path.abspath(os.fspath(path))))
        root = _comparable_real_path(self._root_real)
        if resolved == root:
            return True
        prefix = root if root.endswith(os.sep) else root + os.sep
        return resolved.startswith(prefix)

    def assert_contained(self, path: PathLike) -> Path:
        """Like :meth:`resolve` but also usable on already absolute paths.

        Relative paths are taken from the cage root, and the same name and
        symlink rules apply.
        """
        text = _as_text(path)
        return self._resolve_absolute(text) if os.path.isabs(text) else self.resolve(text)


def resolve_safe_path(
    base: PathLike,
    candidate: PathLike,
    *,
    no_symlinks: bool = True,
    allow_absolute: bool = False,
    decode_check: bool = False,
) -> Path:
    """Convenience wrapper for :class:`PathCage`."""
    return PathCage(base, no_symlinks=no_symlinks, allow_absolute=allow_absolute, decode_check=decode_check).resolve(candidate)


def _is_safe_replacement(replacement: object) -> bool:
    if not isinstance(replacement, str) or ".." in replacement:
        return False
    if any(ch in "/\\:" for ch in replacement):
        return False
    try:
        # Surrounded by letters so only the characters themselves are judged.
        check_lexical("a" + replacement + "a")
    except PathCageError:
        return False
    return True


def sanitize_filename(name: str, *, replacement: str = "_", max_length: int = 255) -> str:
    """Return a conservative, single component safe filename.

    Separators and traversal/control/Windows constructs are replaced, not
    merely removed, so distinct hostile inputs get distinct repairs.  If the
    entire input is unsafe, or truncation leaves a reserved or otherwise
    unsafe name, ``"unnamed"`` is the fallback; that fallback, like the
    ``max_length`` truncation, can collapse names that were already unusable.

    ``max_length`` counts characters.  Up to 255 the result is also kept within
    255 UTF-8 bytes, the usual filesystem limit.  An unsafe ``replacement``
    raises :class:`ValueError`.
    """
    if not isinstance(name, str):
        raise PathCageError(ErrorCode.EMPTY_PATH, "filename must be a string", type(name).__name__)

    if not _is_safe_replacement(replacement):
        raise ValueError("replacement must be text that is safe inside a filename")

    out: List[str] = []
    for ch in name:
        if ch in ("/", "\\") or ord(ch) < 32 or ord(ch) == 127:
            out.append(replacement)
        elif ch in _CONFUSABLES or ch in _BIDI_OVERRIDES:
            out.append(replacement)
        elif ch == ":":
            out.append(replacement)
        elif 0x80 <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF:
            out.append(replacement)
        elif folds_to_path_syntax(ch):
            out.append(replacement)
        else:
            out.append(ch)

    cleaned = "".join(out).strip(" .")
    cleaned = _SEPARATOR_RE.sub(replacement, cleaned)
    while ".." in cleaned:
        cleaned = cleaned.replace("..", replacement)
    cleaned = cleaned.replace("\x00", "")

    max_length = max(1, int(max_length))
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip(" .")
    if max_length <= _MAX_NAME_BYTES:
        encoded = cleaned.encode("utf-8", "surrogatepass")
        if len(encoded) > _MAX_NAME_BYTES:
            cleaned = encoded[:_MAX_NAME_BYTES].decode("utf-8", "ignore").rstrip(" .")
    if not cleaned or not is_safe_component(cleaned):
        cleaned = "unnamed"
    return cleaned


__all__ = [
    "PathCage",
    "resolve_safe_path",
    "sanitize_filename",
    "PathCageError",
    "ErrorCode",
]

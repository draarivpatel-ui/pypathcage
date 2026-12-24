"""String level normalization and platform agnostic filename validation.

Every check here is purely lexical (it never touches the filesystem) so it can
be applied uniformly to user supplied paths and to archive member names.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable, Tuple

from .errors import ErrorCode, PathCageError

# Confidence: map "look alike" code points to the ASCII character an attacker
# is trying to impersonate.  This is deliberately a small, high confidence
# table rather than a full confusables list, so ordinary international names
# are not rejected.  NFKC would also fold fullwidth slashes/dots, but doing it
# explicitly lets us raise a precise error code and keeps the order of checks
# deterministic.
_CONFUSABLES = {
    "\uff0f": "/",   # FULLWIDTH SOLIDUS
    "\uff3c": "\\",  # FULLWIDTH REVERSE SOLIDUS
    "\uff0e": ".",   # FULLWIDTH FULL STOP
    "\u2215": "/",   # DIVISION SLASH
    "\u2216": "\\",  # SET MINUS
    "\u2044": "/",   # FRACTION SLASH
    "\u2024": ".",   # ONE DOT LEADER
    "\uff1a": ":",   # FULLWIDTH COLON (ADS look alike)
    "\uff04": "$",
}

_BIDI_OVERRIDES = frozenset(
    ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"]
)

# C0 controls, DEL and the C1 range.  Tab/newline are included because they
# are common in "benign head + hidden tail" command and archive smuggling.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_WINDOWS_RESERVED_BASE = frozenset(
    ["con", "prn", "aux", "nul", "conin$", "conout$"]
    + ["com{0}".format(i) for i in range(1, 10)]
    + ["lpt{0}".format(i) for i in range(1, 10)]
)

_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# \\?\, \\.\, \\??\, and any other UNC style prefix starting with two slashes.
_UNC_RE = re.compile(r"^[\\/]{2}")
_DEVICE_PREFIX_RE = re.compile(r"^[\\/]{2}[?.]")


def normalize_confusables(text: str) -> Tuple[str, bool]:
    """Return ``(normalized, changed)`` with the table look alikes folded.

    This is only the small high confidence table above, not a general NFKC
    fold.  ``check_lexical`` and ``check_windows_lexical`` separately use
    NFKC to catch characters that only become dangerous after normalization.
    """
    folded = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    return folded, folded != text


def folds_to_path_syntax(char: str) -> bool:
    """True when NFKC would turn ``char`` into a path separator or colon.

    Attackers use compatibility characters such as SMALL REVERSE SOLIDUS
    (U+FE68, folds to a backslash) or SMALL COLON (U+FE55) to smuggle path
    syntax past a table of fullwidth look alikes.  Any consumer that later
    NFKC normalizes the name would see a real separator, so reject the
    character here.
    """
    if len(char) != 1 or ord(char) < 0x80:
        return False
    folded = unicodedata.normalize("NFKC", char)
    if folded == char:
        return False
    return "/" in folded or "\\" in folded or ":" in folded


def folds_to_reserved_name(component: str) -> bool:
    """True when NFKC turns ``component`` into a Windows reserved device name."""
    folded = unicodedata.normalize("NFKC", component)
    return folded != component and is_windows_reserved(folded)


def check_lexical(value: str, *, allow_nul: bool = False) -> str:
    """Validate that ``value`` contains no characters that can subvert paths.

    Raises :class:`PathCageError` with a precise code on the first problem.
    The returned string is the original value, unmodified.
    """
    if not isinstance(value, str):
        raise PathCageError(ErrorCode.EMPTY_PATH, "path must be a string", type(value).__name__)
    if value == "":
        raise PathCageError(ErrorCode.EMPTY_PATH, "path must not be empty")

    for ch in value:
        if ch == "\x00":
            if not allow_nul:
                raise PathCageError(ErrorCode.NUL_BYTE, "path contains a NUL byte")
        elif ch in _BIDI_OVERRIDES:
            raise PathCageError(ErrorCode.BIDI_OVERRIDE, "path contains a bidirectional override")
        elif _CONTROL_RE.match(ch):
            raise PathCageError(ErrorCode.CONTROL_CHARACTER, "path contains a control character")
        elif ch in _CONFUSABLES:
            raise PathCageError(ErrorCode.UNICODE_CONFUSABLE, "path contains a Unicode look alike", hex(ord(ch)))
        elif folds_to_path_syntax(ch):
            raise PathCageError(ErrorCode.UNICODE_CONFUSABLE, "path contains a Unicode look alike", hex(ord(ch)))
    if not value.isascii():
        # TWO DOT LEADER and friends become a navigation component as soon as
        # anything normalizes the name.
        for part in split_components(value):
            folded = unicodedata.normalize("NFKC", part)
            if folded != part and folded in (".", ".."):
                raise PathCageError(ErrorCode.UNICODE_CONFUSABLE, "path contains a dot segment look alike", part)
    return value


def split_components(value: str) -> Iterable[str]:
    """Split a lexical path on both POSIX and Windows separators.

    Collapses repeated separators but keeps ``.`` and ``..`` components so the
    caller can apply its own traversal policy.
    """
    normalized = value.replace("\\", "/")
    return [part for part in normalized.split("/") if part != ""]


def is_windows_reserved(component: str) -> bool:
    """True for CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM1..9, LPT1..9 with any extension."""
    base = component.split(".", 1)[0].rstrip(" ")
    return base.lower() in _WINDOWS_RESERVED_BASE


def check_windows_lexical(value: str) -> None:
    """Reject Windows paths that are unsafe even when running on POSIX.

    Archive names must be portable: a member named ``C:\\evil`` or
    ``file.txt:stream`` is not a normal file on any supported platform, so we
    reject it everywhere rather than depending on the host OS.
    """
    if _DEVICE_PREFIX_RE.match(value) or _UNC_RE.match(value):
        raise PathCageError(ErrorCode.WINDOWS_UNC, "UNC or device prefix is not allowed", value)
    if _DRIVE_RE.match(value):
        raise PathCageError(ErrorCode.WINDOWS_DRIVE, "Windows drive letter is not allowed", value)
    for part in split_components(value):
        if part in (".", ".."):
            # Navigation components are handled by the traversal policy.
            continue
        if ":" in part:
            raise PathCageError(ErrorCode.WINDOWS_ADS, "Windows alternate data stream is not allowed", part)
        if is_windows_reserved(part):
            raise PathCageError(ErrorCode.WINDOWS_RESERVED_NAME, "Windows reserved device name is not allowed", part)
        if folds_to_reserved_name(part):
            raise PathCageError(
                ErrorCode.UNICODE_CONFUSABLE,
                "Windows reserved device name look alike is not allowed",
                part,
            )
        if part != part.rstrip(" ."):
            raise PathCageError(
                ErrorCode.WINDOWS_TRAILING_CHAR,
                "Windows trailing dot or space is not allowed",
                part,
            )


def is_safe_component(component: str) -> bool:
    """Cheap boolean form used by the filename sanitizer."""
    if component in ("", ".", ".."):
        return False
    try:
        check_lexical(component)
        check_windows_lexical(component)
    except PathCageError:
        return False
    return True


_PERCENT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
MAX_DECODE_LAYERS = 8


def decode_percent_once(value: str) -> Tuple[str, bool]:
    """Decode every syntactically valid ``%HH`` run in one pass.

    Invalid UTF-8 inside a run is reported instead of silently aborting the
    whole layer, which would let ``%2e%2e%2f%ZZ`` hide a traversal behind a
    malformed tail.
    """
    malformed = False

    def replace(match) -> str:
        nonlocal malformed
        run = match.group(0)
        raw = bytes(int(run[index + 1:index + 3], 16) for index in range(0, len(run), 3))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            malformed = True
            return run

    return _PERCENT_RUN_RE.sub(replace, value), malformed


def inspect_decoded_layer(decoded: str, original: str, depth: int) -> None:
    """Reject hostile content revealed by one percent decode layer.

    Unlike the raw segment walk there is no legitimate reason to encode any
    of these forms, so every one of them is rejected as encoded traversal.
    """
    flat = decoded.replace("\\", "/")
    parts = flat.split("/")
    for part in parts:
        if part.startswith(".."):
            raise PathCageError(
                ErrorCode.ENCODED_TRAVERSAL,
                "encoded traversal detected at decode layer {0}".format(depth),
                original,
            )
    if _DRIVE_RE.match(flat):
        raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded drive letter detected at decode layer {0}".format(depth), original)
    if flat.startswith("//") or flat.startswith("/"):
        raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded absolute path detected at decode layer {0}".format(depth), original)
    if "\x00" in flat:
        raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded null byte detected at decode layer {0}".format(depth), original)
    if _CONTROL_RE.search(decoded):
        raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded control character detected at decode layer {0}".format(depth), original)
    if "\\" in decoded:
        raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded backslash separator detected at decode layer {0}".format(depth), original)
    for part in parts:
        if part in ("", "."):
            continue
        if ":" in part:
            raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded alternate data stream detected at decode layer {0}".format(depth), original)
        if is_windows_reserved(part):
            raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded reserved device name detected at decode layer {0}".format(depth), original)
        if not part.startswith("..") and (part.endswith(".") or part.endswith(" ")):
            raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "encoded trailing dot or space detected at decode layer {0}".format(depth), original)


def decode_percent_layers(value: str, original: str, inspect: bool = True) -> str:
    """Decode up to eight percent-encoded layers, inspecting each one.

    Stopping early must not count as a pass: whatever is still encoded at the
    cap was never inspected, so it is rejected as well.
    """
    layer = value
    seen = {layer}
    for depth in range(1, MAX_DECODE_LAYERS + 1):
        decoded, malformed = decode_percent_once(layer)
        if malformed:
            raise PathCageError(ErrorCode.ENCODED_TRAVERSAL, "percent-encoded bytes are not valid UTF-8", original)
        if decoded == layer or decoded in seen:
            break
        seen.add(decoded)
        if inspect:
            inspect_decoded_layer(decoded, original, depth)
        layer = decoded
    if inspect and decode_percent_once(layer)[0] != layer:
        raise PathCageError(
            ErrorCode.ENCODED_TRAVERSAL,
            "input is still percent-encoded after {0} layers".format(MAX_DECODE_LAYERS),
            original,
        )
    return layer

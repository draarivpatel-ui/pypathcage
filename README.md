# pypathcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pypathcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pypathcage)

pypathcage checks file paths and ZIP or TAR archives that come from someone you do not trust, before they touch your disk. It keeps every path inside the folder you chose, and it uses only the Python standard library.

## Install

```bash
python3 -m pip install pypathcage
```

For a source checkout, use `python3 -m pip install .`.

## Example

```python
import io
import tempfile
import zipfile

from pypathcage import PathCageError, safe_extract_zip, sanitize_filename

# An upload that tries to write outside the folder.
upload = io.BytesIO()
with zipfile.ZipFile(upload, "w") as zf:
    zf.writestr("readme.txt", "hello")
    zf.writestr("../../evil.sh", "rm -rf /")

with tempfile.TemporaryDirectory() as destination:
    try:
        safe_extract_zip(upload, destination)
    except PathCageError as exc:
        print(exc.code.value, "-", exc)

print(sanitize_filename("../../report?.pdf"))
```

Output:

```text
traversal - archive member escapes the root (detail: '../../evil.sh')
___report?.pdf
```

## Limits

- The destination folder must already exist, and nobody else may change it while you extract.
- Links and encrypted ZIP members are rejected by default. ZIP links and TAR hard links are always rejected.
- Extracted files get normal permissions for new files. The archive's own permissions, owners and dates are not restored, so an executable loses its executable bit.
- If a TAR fails halfway, everything it wrote is undone. A ZIP is checked completely before the first write, but if a member turns out to be damaged, or your disk cannot store its name, the members before it stay. The bad one is not written.
- `inspect_zip` and `inspect_tar` read the sizes the archive claims. Extraction counts the real bytes.
- Names that are only a problem on Windows, such as `a:b.txt` or `aux.c`, are rejected everywhere.
- Archive member names are checked through up to eight percent-encoded layers, so encoded traversal, separators, device names and malformed UTF-8 escapes are rejected. For path resolution the same check is opt-in with `decode_check=True`; without it a percent form such as `%2e%2e` is an ordinary literal name on disk.
- It is not a virus scanner.

## What it rejects

- `..` that climbs above the folder, absolute paths, and mixed separators such as `..\..\evil`
- NUL bytes and control characters
- Unicode look alikes such as `／`, `＼` and `．`, and characters that hide the real order of a name
- Windows drive letters, UNC paths, `\\?\` prefixes, alternate data streams and reserved device names such as `CON`, `COM1` and `LPT9`
- Symlinks on the way, including below a folder that does not exist yet
- Two members that would land on the same file on a filesystem that ignores case
- In a ZIP, a name that is both a file and a folder
- TAR devices and FIFOs
- Archives with too many files, too many bytes or a compression ratio above the limit

## Core API

### PathCage and resolve_safe_path

```python
from pathlib import Path
from pypathcage import PathCage, resolve_safe_path, PathCageError, ErrorCode

root = Path("/srv/uploads")
cage = PathCage(root)

try:
    safe = cage.resolve("../secret.txt")
except PathCageError as exc:
    if exc.code == ErrorCode.TRAVERSAL:
        print("rejected traversal attempt")
```

`resolve_safe_path(root, candidate)` is a one-shot wrapper around `PathCage`. The root must exist.

`resolve` accepts relative paths only, unless you create the cage with `allow_absolute=True`. `assert_contained(path)` applies the same rules and also accepts absolute paths.

The default `no_symlinks=True` rejects any symlink encountered on the resolved path, including a symlinked ancestor of a nonexistent tail. With `no_symlinks=False`, containment is still enforced using `os.path.realpath`, so a symlink that points outside the root is rejected with `OUTSIDE_ROOT`.

### sanitize_filename

```python
from pypathcage import sanitize_filename

safe_name = sanitize_filename(user_filename)  # single safe path component
```

Separators, control characters, NUL bytes, Unicode look alikes and colons are replaced with `_`. The result never contains `..`, a separator, or a reserved device name, and it fits in 255 bytes. If nothing safe is left, you get `unnamed`. Other characters that Windows does not allow in names, such as `?` and `*`, are kept.

## Safe archive extraction

### Replace tarfile.extractall()

```python
# Before (unsafe)
with tarfile.open(upload) as tf:
    tf.extractall(destination)

# After
from pypathcage import safe_extract_tar
safe_extract_tar(upload, destination)
```

### Replace zipfile.extractall()

```python
# Before (unsafe)
with zipfile.ZipFile(upload) as zf:
    zf.extractall(destination)

# After
from pypathcage import safe_extract_zip
safe_extract_zip(upload, destination)
```

The destination folder must exist. Both extractors accept a path or a file object, and the ZIP extractor also accepts an already-open `ZipFile`. TAR extraction and inspection intentionally reject already-open `TarFile` objects because their first metadata block was parsed before `pypathcage` could enforce its byte, ratio and metadata budgets.

ZIP symlink entries (Unix mode `0o120000` in the external attributes) and encrypted ZIP members are rejected instead of being silently turned into regular files, because the extractor never calls `ZipFile.extract`. TAR link members are rejected by default. Symlinks can be enabled explicitly with `ArchiveLimits(no_symlinks=False, allow_links=True)`, which still checks every target for containment; TAR hardlinks are always rejected because their archive-root-relative target semantics are not safe to treat as symlinks.

Both take an `ArchiveLimits` object:

```python
from pypathcage import ArchiveLimits, safe_extract_zip

limits = ArchiveLimits(
    max_files=1000,
    max_file_bytes=10 * 1024 * 1024,
    max_total_bytes=50 * 1024 * 1024,
    max_compression_ratio=100.0,
)
report = safe_extract_zip(upload, destination, limits=limits)
print(report.total_uncompressed)
```

For compressed TAR input, the ratio is measured from the compressed input size and the decompressed TAR byte stream monitored while parsing, including headers, sparse metadata, padding, and skipped payloads. If that compressed size cannot be determined exactly, such as a non-seekable stream or an externally decompressed object, the archive is rejected rather than exempted from the limit.

### Inspect without extracting

```python
from pypathcage import inspect_zip, inspect_tar

report = inspect_zip("bundle.zip")
print(report.member_count, report.names)
```

### Flask uploads

`extract_request_archive` extracts an archive from `request.files`:

```python
import shutil
import tempfile

from flask import Flask
from pypathcage import ArchiveLimits, PathCageError
from pypathcage.contrib.flask import extract_request_archive

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.config["PYPATHCAGE_ARCHIVE_LIMITS"] = ArchiveLimits(max_files=1000)


@app.post("/upload")
def upload():
    destination = tempfile.mkdtemp(dir="/srv/uploads")
    try:
        report = extract_request_archive("bundle", destination)
    except PathCageError as exc:
        shutil.rmtree(destination)
        return {"code": exc.code.value}, 400
    return {"files": report.regular_files}
```

The content decides between ZIP and TAR. The filename from the client is never used as a path, and an upload whose name promises the other kind is rejected. Without `PYPATHCAGE_ARCHIVE_LIMITS` the default limits apply. They limit what is extracted, so set `MAX_CONTENT_LENGTH` to limit the upload itself. Flask is not a dependency of this package.

`/srv/uploads` must exist. Use a new, empty folder for each upload, as `mkdtemp` makes here. A file that is already in the destination is replaced by a member with the same name.

## CLI

```sh
python3 -m pypathcage inspect bundle.zip
python3 -m pypathcage inspect bundle.tar.gz --json
python3 -m pypathcage inspect bundle.zip --max-files 100 --max-ratio 50
python3 -m pypathcage inspect downloads/
python3 -m pypathcage inspect 'downloads/*.zip' --max-files 100
```

A directory selects the regular files directly inside it. Quote a glob so the CLI receives the pattern. Both forms skip symlink entries and print one JSON object per file in sorted path order, even without `--json`. An existing file name such as `bundle[1].zip` takes precedence over glob expansion.

Each line contains `path` and either the usual JSON `report` or an `error` code and `message`. Limits apply to each file separately. The command continues after a rejection and exits with status `1` if any file failed or no files matched.

Exit status is `0` for an archive that passed, `1` for a rejection or an unreadable file and `2` for a usage error. The current folder has no effect on the result.

## Error codes

Every rejection raises `PathCageError`, a `ValueError` subclass with a typed `.code` from the `ErrorCode` enum. Codes cover traversal, absolute paths, NUL bytes, control characters, Unicode look alikes, bidirectional overrides, Windows drive/UNC/ADS/reserved-name/trailing-character constructs, symlinks, out-of-root resolution, file count, per-file and total byte limits, compression ratio, duplicate names and unsupported members.

## Threat model

`pypathcage` assumes the archive or path is fully attacker-controlled and that the destination directory is trusted. It aims to guarantee:

1. Every extracted member resolves inside the destination root, including through symlinked ancestors and link members.
2. No archive member can create a device, FIFO or other special file.
3. File count, per-file bytes, total uncompressed bytes and compression ratio are enforced on real extracted bytes, not just headers.
4. Lexically hostile names are rejected consistently on every platform.

Links are rejected by default. If you allow them, extraction checks where every link really ends and undoes everything if one leaves the folder. `inspect_tar` can only check the text of each link.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

The tests build hostile ZIP and TAR archives in temporary folders and remove them afterwards.

## License

MIT. See [LICENSE](https://github.com/draarivpatel-ui/pypathcage/blob/main/LICENSE).

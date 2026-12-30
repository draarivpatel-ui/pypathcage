# Changelog

## 1.3.1 - 2026-12-30

- Corrected Windows path resolution and archive extraction edge cases involving rooted paths, symlink spellings, backslash ZIP entries, rollback of replaced files, and symlinks from TAR archives that could not be opened.

## 1.3.0 - 2026-12-26

- Added `extract_request_archive` in `pypathcage.contrib.flask` for ZIP and TAR uploads from Flask `request.files`, with configurable archive limits.
- The CLI now inspects directories and quoted globs in sorted order and writes one JSON object per file.
- CLI output escapes archive names that the output stream cannot display and falls back to UTF-8 when the stream names an unusable codec.

## 1.2.0 - 2026-12-24

- Archive member names are now validated through up to eight percent decode layers: encoded traversal, separators, absolute paths, drive letters, device names, alternate data streams, control characters, Unicode look alikes of all of these and malformed UTF-8 escapes are rejected, matching the `pathcage` archive default. A name such as `time%3A12.txt`, which decodes to a colon, is refused as well.
- `PathCage` and `resolve_safe_path` accept `decode_check=True` to apply the same inspection to path resolution.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Made the README license link absolute.

## 1.1.0 - 2026-12-23

- Applied one set of path rules everywhere and kept already written files when a ZIP is damaged.
- Raised typed errors for damaged ZIPs and checked names before writing them.

## 1.0.0 - 2026-11-26

Initial release.

- Path traversal protection, safe ZIP and TAR extraction, archive inspection, decompression limits, symlink and reserved-name defenses, a command line interface, and type information.

# Changelog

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

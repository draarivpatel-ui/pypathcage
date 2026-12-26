"""Tests for the ``python3 -m pypathcage inspect`` command."""

from __future__ import annotations

import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pypathcage.__main__ import main

from _helpers import make_tar, make_zip


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help_returns_two(self):
        code, out, _ = self._run()
        self.assertEqual(code, 2)
        self.assertIn("usage", out)

    def test_inspect_valid_zip(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("a.txt", b"hello")]))
        code, out, err = self._run("inspect", str(path))
        self.assertEqual(code, 0)
        self.assertIn("kind: zip", out)
        self.assertIn("a.txt", out)

    def test_text_report_escapes_names_outside_stdout_encoding(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("東京.txt", b"hello")]))
        buffer = io.BytesIO()
        with io.TextIOWrapper(buffer, encoding="ascii") as stdout, redirect_stdout(stdout):
            self.assertEqual(main(["inspect", str(path)]), 0)
            stdout.flush()
            self.assertIn(br"\u6771\u4eac.txt", buffer.getvalue())

    def test_text_report_survives_an_unusable_stdout_encoding(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("東京.txt", b"hello")]))
        for encoding in ("no-such-codec", "base64", "idna", "unknown\0x"):
            class Stream(io.StringIO):
                pass

            Stream.encoding = encoding
            with self.subTest(encoding=encoding), redirect_stdout(Stream()) as stdout:
                self.assertEqual(main(["inspect", str(path)]), 0)
                self.assertIn("東京.txt", stdout.getvalue())

    def test_inspect_valid_tar(self):
        path = self.root / "a.tar"
        path.write_bytes(make_tar([("a.txt", b"hello")]))
        code, out, _ = self._run("inspect", str(path))
        self.assertEqual(code, 0)
        self.assertIn("kind: tar", out)

    def test_inspect_valid_targz(self):
        path = self.root / "a.tar.gz"
        path.write_bytes(make_tar([("a.txt", b"hello")], mode="w:gz"))
        code, out, _ = self._run("inspect", str(path))
        self.assertEqual(code, 0)

    def test_inspect_hostile_compressed_tar_probe_uses_guard(self):
        payload = b"0" * 200000
        path = self.root / "bomb.tar.gz"
        path.write_bytes(gzip.compress(make_tar([("zeros.txt", payload)])))
        code, _, err = self._run(
            "inspect", str(path), "--max-ratio", "2",
            "--max-file-bytes", "300000", "--max-total-bytes", "300000",
        )
        self.assertEqual(code, 1)
        self.assertIn("compression_ratio", err)

    def test_inspect_json_output(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("a.txt", b"x")]))
        code, out, _ = self._run("inspect", str(path), "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["kind"], "zip")
        self.assertEqual(payload["names"], ["a.txt"])

    def test_inspect_zip_slip_exit_one(self):
        path = self.root / "evil.zip"
        path.write_bytes(make_zip([("../evil.txt", b"x")]))
        code, out, err = self._run("inspect", str(path))
        self.assertEqual(code, 1)
        self.assertIn("traversal", err)

    def test_inspect_tar_slip_exit_one(self):
        path = self.root / "evil.tar"
        path.write_bytes(make_tar([("../evil.txt", b"x")]))
        code, _, err = self._run("inspect", str(path))
        self.assertEqual(code, 1)
        self.assertIn("traversal", err)

    def test_inspect_unknown_format_exit_one(self):
        path = self.root / "random.bin"
        path.write_bytes(b"not an archive")
        code, _, err = self._run("inspect", str(path))
        self.assertEqual(code, 1)
        self.assertIn("invalid_archive", err)

    def test_inspect_custom_limits(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("a.txt", b"x"), ("b.txt", b"y")]))
        code, _, err = self._run("inspect", str(path), "--max-files", "1")
        self.assertEqual(code, 1)
        self.assertIn("file_count", err)

    def test_inspect_ratio_limit(self):
        path = self.root / "bomb.zip"
        path.write_bytes(make_zip([("bomb.txt", b"A" * 100_000)]))
        code, _, err = self._run(
            "inspect", str(path), "--max-ratio", "2",
            "--max-file-bytes", "1000000", "--max-total-bytes", "1000000",
        )
        self.assertEqual(code, 1)
        self.assertIn("compression_ratio", err)

    def test_inspect_missing_file_exit_one(self):
        code, _, err = self._run("inspect", str(self.root / "missing.zip"))
        self.assertEqual(code, 1)

    def test_directory_reports_each_file_in_order_and_continues(self):
        (self.root / "d.zip").write_bytes(make_zip([("ok.txt", b"x")]))
        (self.root / "c.bin").write_bytes(b"not an archive")
        (self.root / "b.tar").write_bytes(make_tar([("/absolute.txt", b"x")]))
        (self.root / "a.zip").write_bytes(make_zip([("../outside.txt", b"x")]))
        (self.root / "nested").mkdir()
        (self.root / "nested" / "ignored.zip").write_bytes(b"ignored")

        code, out, err = self._run("inspect", str(self.root))
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        rows = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(
            [Path(row["path"]).name for row in rows],
            ["a.zip", "b.tar", "c.bin", "d.zip"],
        )
        self.assertEqual(
            [row["error"] for row in rows[:3]],
            ["traversal", "absolute_path", "invalid_archive"],
        )
        self.assertEqual(rows[3]["report"]["names"], ["ok.txt"])

    def test_glob_filters_files_and_applies_limits_per_archive(self):
        (self.root / "other.txt").write_bytes(b"ignored")
        (self.root / "b.zip").write_bytes(make_zip([("ok", b"x")]))
        (self.root / "a.zip").write_bytes(make_zip([("a", b"x"), ("b", b"y")]))
        pattern = str(self.root / "*.zip")
        code, out, _ = self._run("inspect", pattern, "--json")
        self.assertEqual(code, 0)
        counts = [json.loads(line)["report"]["member_count"] for line in out.splitlines()]
        self.assertEqual(counts, [2, 1])

        code, out, _ = self._run("inspect", pattern, "--max-files", "1")
        self.assertEqual(code, 1)
        first, second = map(json.loads, out.splitlines())
        self.assertEqual(first["error"], "file_count")
        self.assertEqual(second["report"]["kind"], "zip")

    def test_glob_matching_one_file_still_returns_a_bulk_result(self):
        path = self.root / "single.tar"
        path.write_bytes(make_tar([("ok", b"x")]))
        code, out, _ = self._run("inspect", str(self.root / "*.tar"))
        self.assertEqual(code, 0)
        row = json.loads(out)
        self.assertEqual(row["path"], str(path))
        self.assertEqual(row["report"]["kind"], "tar")

    def test_empty_bulk_selection_is_not_a_success(self):
        for selection in (self.root, self.root / "*.zip"):
            with self.subTest(selection=selection):
                code, out, err = self._run("inspect", str(selection))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertIn("no files", err)

    def test_literal_file_with_brackets_keeps_single_report(self):
        path = self.root / "bundle[1].zip"
        path.write_bytes(make_zip([("ok", b"x")]))
        (self.root / "bundle1.zip").write_bytes(b"not an archive")
        code, out, _ = self._run("inspect", str(path), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["names"], ["ok"])

    def test_module_entry_point(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        result = subprocess.run(
            [sys.executable, "-m", "pypathcage", "--help"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage", result.stdout)

    def test_module_entry_point_inspect(self):
        path = self.root / "a.zip"
        path.write_bytes(make_zip([("a.txt", b"hello")]))
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        result = subprocess.run(
            [sys.executable, "-m", "pypathcage", "inspect", str(path), "--json"],
            capture_output=True, text=True, env=env, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["kind"], "zip")


if __name__ == "__main__":
    unittest.main()

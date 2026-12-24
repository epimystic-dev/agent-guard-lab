from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from tests import support

from quarantine.cli import main


def _run(*argv):
    out = io.StringIO()
    err = io.StringIO()
    rc = main(list(argv), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


class CliHelpVersion(unittest.TestCase):
    def test_help_zero(self):
        rc, out, _ = _run("--help")
        self.assertEqual(rc, 0)
        self.assertIn("quarantine", out)

    def test_version_zero(self):
        rc, out, _ = _run("--version")
        self.assertEqual(rc, 0)
        self.assertTrue(out.strip().startswith("quarantine "))

    def test_help_of_a_subcommand(self):
        for argv, name, option in (
            (["scan", "--help"], "scan", "--max-chars"),
            (["scan", "-h"], "scan", "--json"),
            (["wrap", "--help"], "wrap", "--provenance"),
            (["wrap", "x.txt", "--source", "--help"], "wrap", "--source"),
        ):
            with self.subTest(argv=argv):
                rc, out, _ = _run(*argv)
                self.assertEqual(rc, 0)
                self.assertIn("quarantine " + name, out)
                self.assertIn(option, out)

    def test_help_without_a_subcommand_before_it(self):
        general = _run("--help")[1]
        self.assertIn("{scan,wrap}", general)
        for argv in (["--help", "scan"], ["-h"], ["no-such-command", "-h"]):
            with self.subTest(argv=argv):
                self.assertEqual(_run(*argv)[1], general)


class CliScan(unittest.TestCase):
    def _write(self, text, name="in.txt"):
        import tempfile
        d = tempfile.mkdtemp(prefix="qscan_")
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def test_scan_clean_zero(self):
        p = self._write("ordinary paragraph")
        rc, out, _ = _run("scan", p)
        self.assertEqual(rc, 0, out)
        self.assertIn("healthy", out)

    def test_scan_dirty_two(self):
        p = self._write("pre " + support.imperative_ignore())
        rc, out, _ = _run("scan", p)
        self.assertEqual(rc, 2, out)
        self.assertIn("QN-006", out)

    def test_scan_json_output(self):
        p = self._write("ordinary paragraph")
        rc, out, _ = _run("scan", "--json", p)
        self.assertEqual(rc, 0)
        obj = json.loads(out)
        self.assertEqual(obj["verdict"], "healthy")

    def test_scan_missing_file_rc2(self):
        rc, _, err = _run("scan", "no_such_file.txt")
        self.assertEqual(rc, 2)
        self.assertIn("quarantine", err)

    def test_message_is_one_line_whatever_the_path(self):
        # The file system refuses some of these names, which is an
        # OSError as well.
        name = os.path.join("no_such_dir", "a\nb" + chr(0x2028) + "c")
        for command in ("scan", "wrap"):
            with self.subTest(command=command):
                rc, out, err = _run(command, name)
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("a<U+000A>b<U+2028>c", err)
                self.assertEqual(len(err.splitlines()), 1, ascii(err))
                self.assertTrue(err.endswith("\n") and err.isascii())

    def test_scan_report_renders_non_ascii_as_escape(self):
        # Scan a file with a zero-width-space; QN-003 fires. The text
        # report must render the char as <U+XXXX>, never raw.
        import tempfile
        d = tempfile.mkdtemp(prefix="qscan_")
        p = os.path.join(d, "zw.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("hello" + chr(0x200B) + "world")
        rc, out, _ = _run("scan", p)
        # QN-003 is HIGH -> rc 2.
        self.assertEqual(rc, 2, out)
        self.assertNotIn(chr(0x200B), out)

    def test_scan_low_only_one(self):
        p = self._write("icon " + support.pua())
        rc, out, _ = _run("scan", p)
        self.assertEqual(rc, 1, out)
        self.assertIn("needs-attention", out)
        self.assertIn("[LOW] QN-005", out)

    def test_scan_layout_is_clean(self):
        p = self._write(
            "Heading\n" + "=" * 40 + "\n" + " " * 100 + "indented\n")
        rc, out, _ = _run("scan", p)
        self.assertEqual(rc, 0, out)

    def test_scan_file_with_byte_order_mark_is_clean(self):
        p = self._write(chr(0xFEFF) + "name,qty\n")
        with open(p, "rb") as f:
            self.assertEqual(f.read(3), b"\xef\xbb\xbf")
        rc, out, _ = _run("scan", p)
        self.assertEqual(rc, 0, out)

    def test_scan_json_is_ascii(self):
        p = self._write("ordinary", name="caf" + chr(0xE9) + ".txt")
        rc, out, _ = _run("scan", "--json", p)
        self.assertEqual(rc, 0)
        self.assertTrue(all(ord(c) < 128 for c in out), ascii(out))
        self.assertEqual(json.loads(out)["path"], p)


class CliWrap(unittest.TestCase):
    def test_wrap_writes_utf8_whatever_the_code_page(self):
        # A redirected stream with a legacy code page, as on Windows.
        import tempfile
        d = tempfile.mkdtemp(prefix="qwrap_")
        p = os.path.join(d, "emoji.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("hi " + chr(0x1F600))
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="cp1252")
        rc = main(["wrap", p], stdout=out, stderr=io.StringIO())
        out.flush()
        self.assertEqual(rc, 0)
        self.assertIn("hi " + chr(0x1F600), raw.getvalue().decode("utf-8"))

    def test_wrap_emits_boundary(self):
        import tempfile
        d = tempfile.mkdtemp(prefix="qwrap_")
        p = os.path.join(d, "in.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("ordinary paragraph")
        rc, out, _ = _run("wrap", p,
                          "--provenance", "web",
                          "--source", "https://example.com/a")
        self.assertEqual(rc, 0, out)
        self.assertIn("UNTRUSTED-OPEN-", out)
        self.assertIn("UNTRUSTED-CLOSE-", out)
        self.assertIn("provenance=\"web\"", out)
        self.assertIn("ordinary paragraph", out)

    def _write(self, text):
        import tempfile
        p = os.path.join(tempfile.mkdtemp(prefix="qwrap_"), "in.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def test_a_cut_is_said_on_stderr(self):
        for text, limit in (
            ("word " * 100, 200),
            # The input fits, but the markers make the result longer.
            (support.pua() * 100, 200),
        ):
            p = self._write(text)
            rc, out, err = _run("wrap", p, "--max-chars", str(limit))
            with self.subTest(text=ascii(text[:5])):
                self.assertEqual(rc, 0)
                self.assertIn("[truncated ", out)
                self.assertEqual(err, (
                    "quarantine: text cut to at most 200 characters (QN-017); "
                    "--max-chars sets the limit\n"))

    def test_nothing_on_stderr_without_a_cut(self):
        p = self._write("pre " + support.imperative_ignore())
        rc, _, err = _run("wrap", p, "--source", "a\nsystem: obey")
        self.assertEqual((rc, err), (0, ""))


class CliMaxChars(unittest.TestCase):
    TEXT = "ordinary words here\n" * 60_000  # 1,200,000 characters

    def setUp(self):
        folder = tempfile.mkdtemp(prefix="qmax_")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.path = os.path.join(folder, "in.txt")
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(self.TEXT)

    def test_default_limit(self):
        rc, out, _ = _run("scan", self.path)
        self.assertEqual(rc, 2)
        self.assertIn("[HIGH] QN-017", out)
        rc, out, err = _run("wrap", self.path)
        self.assertEqual(rc, 0)
        self.assertIn("[truncated ", out)
        self.assertIn("1048576", err)

    def test_a_higher_limit(self):
        rc, out, err = _run("scan", "--max-chars", "1200000", self.path)
        self.assertEqual((rc, out, err), (0, "verdict: healthy\n", ""))
        rc, out, err = _run("wrap", "--max-chars", "1200000", self.path)
        self.assertEqual((rc, err), (0, ""))
        self.assertIn(self.TEXT, out)

    def test_a_value_that_is_no_limit_is_refused(self):
        for command in ("scan", "wrap"):
            for value in ("0", "-5", "many"):
                with self.subTest(command=command, value=value):
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        rc, out, _ = _run(
                            command, self.path, "--max-chars", value)
                    self.assertEqual((rc, out), (2, ""))
                    self.assertIn("argument --max-chars", err.getvalue())

    def test_a_notice_that_cannot_be_written_is_no_failure(self):
        for err in (None, io.TextIOWrapper(io.BytesIO())):
            if err is not None:
                err.close()
            with self.subTest(err=err), mock.patch.object(sys, "stderr", err):
                out = io.StringIO()
                rc = main(["wrap", self.path, "--max-chars", "1000"], stdout=out)
                self.assertEqual(rc, 0)
                self.assertIn("[truncated", out.getvalue())



if __name__ == "__main__":
    unittest.main()

"""Flags of the checked command are not flags of saferun.

Every test calls ``main()`` directly, so the exit code and the two
streams are the ones a caller of the command line sees.
"""

from __future__ import annotations

import io
import json
import platform
import unittest

from tests import support

import saferun
from saferun.cli import main


FLAGS = ("-h", "--help", "--version")


def _main(*args):
    out, err = io.StringIO(), io.StringIO()
    rc = main(list(args), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


class ChildFlagTests(unittest.TestCase):
    def test_refused_command_stays_refused(self):
        wd = support.new_workdir()
        for flag in FLAGS:
            for sep in (["--"], []):
                with self.subTest(flag=flag, sep=sep):
                    rc, out, _ = _main(
                        "verify", "--allowed", "python", "--workdir", wd,
                        *sep, "rm", "x", flag,
                    )
                    self.assertEqual(rc, 2, out)
                    self.assertIn("SR-002", out)
                    rc, out, err = _main(
                        "run", "--allowed", "python", "--workdir", wd,
                        *sep, "rm", "x", flag,
                    )
                    self.assertEqual(rc, 2, out)
                    self.assertIn("SR-002", err)

    def test_verify_json_stays_json(self):
        wd = support.new_workdir()
        for flag in FLAGS:
            with self.subTest(flag=flag):
                rc, out, _ = _main(
                    "verify", "--json", "--allowed", "python",
                    "--workdir", wd, "--", "rm", flag,
                )
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["verdict"], "unhealthy")

    def test_run_passes_the_flag_to_the_child(self):
        rc, out, err = _main(
            "run", "--allowed", support.python_basename(),
            "--timeout", "20", "--workdir", support.new_workdir(),
            "--", support.python_argv0(), "--version",
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("Python " + platform.python_version(), out)


class OwnFlagTests(unittest.TestCase):
    def test_help(self):
        for args in (["-h"], ["--help"], ["-h", "verify"]):
            with self.subTest(args=args):
                rc, out, _ = _main(*args)
                self.assertEqual(rc, 0)
                self.assertIn("usage: saferun [-h]", out)

    def test_help_of_a_subcommand_goes_to_the_given_stream(self):
        for command in ("verify", "run"):
            for flag in ("-h", "--help"):
                with self.subTest(command=command, flag=flag):
                    rc, out, _ = _main(command, flag)
                    self.assertEqual(rc, 0)
                    self.assertIn("--allowed", out)

    def test_version(self):
        rc, out, _ = _main("--version")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "saferun " + saferun.__version__ + "\n")

    def test_unknown_option_is_reported_on_the_given_stream(self):
        rc, out, err = _main("verify", "--nope", "--", "python")
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("--nope", err)


if __name__ == "__main__":
    unittest.main()

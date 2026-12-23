"""Shared test helpers for actionlog.

Keeps temp-file scratch under a dot-prefixed, gitignored directory
and gives tests a fixed-clock helper so hash values are stable
across test runs.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
from typing import List

from actionlog import ActionLog
from actionlog.cli import main
from actionlog.log import _canonical_bytes

_PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..")
)
_LOCAL_TMP = os.path.join(_PROJECT_ROOT, ".pytest_tmp")
os.makedirs(_LOCAL_TMP, exist_ok=True)
tempfile.tempdir = _LOCAL_TMP


class FixedClock:
    """Deterministic clock for test stability.

    Each call returns a monotonically increasing ISO-8601 string
    starting from 2026-10-25T00:00:00Z.
    """

    def __init__(self, start: int = 0) -> None:
        self._n = start

    def __call__(self) -> str:
        v = self._n
        self._n += 1
        # Encode as a trailing seconds offset so values are distinct
        # and all parse as valid ISO-8601.
        return "2026-10-25T00:00:{:02d}Z".format(v % 60)


def new_log_path() -> str:
    f = tempfile.NamedTemporaryFile(
        suffix=".jsonl", delete=False, dir=_LOCAL_TMP,
    )
    path = f.name
    f.close()
    # Delete the empty file; the log creates it on first append.
    try:
        os.unlink(path)
    except OSError:
        pass
    return path


def seeded_log(n: int = 3) -> str:
    """Write n records to a new file and return its path."""
    path = new_log_path()
    log = ActionLog(path=path, clock=FixedClock())
    for i in range(n):
        log.append("evt-" + str(i), {"i": i})
    log.close()
    return path


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_bytes(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)


def snapshot(path: str):
    """The bytes of the log and of its sidecar (None if missing)."""
    return tuple(
        read_bytes(p) if os.path.exists(p) else None
        for p in (path, path + ".head")
    )


def rule_ids(result) -> List[str]:
    return [f.rule_id for f in result.scan.findings]


def run_main(*args):
    """Run the CLI in this process; return (rc, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    rc = main(list(args), stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def reseal(line: bytes, **changes) -> bytes:
    """Change fields of a stored line and give it a matching hash."""
    d = json.loads(line)
    d.update(changes)
    del d["self_hash"]
    d["self_hash"] = hashlib.sha256(_canonical_bytes(d)).hexdigest()
    return _canonical_bytes(d)

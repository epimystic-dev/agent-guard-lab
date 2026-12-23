"""doneproof - an agent may say "done" only when a fresh look at the outside says so too.

Public surface:

- ``Run`` / ``Attempt``            one task: expectations, tries, and the guarded end
- ``resume`` / ``verify``          continue a saved record; check one
- ``Check`` / ``Report``           what verify() and done() / stop() return
- ``Status`` / ``Reading``         one expectation at one moment; what a reader found
- ``Reader`` / ``ABSENT``          a way of looking at one place; "nothing is there"
- ``path_kind``, ``file_sha256``, ``json_value``, ``text_count``, ``folder_sha256``   ready-made readers
- ``DoneproofError`` and below     every refusal, with rule ids and readings
- ``Severity``, ``Verdict``, ``Finding``, ``ScanResult``, ``Rule``, ``ALL_RULES``     the lab's shared types
"""

from __future__ import annotations

__version__ = "0.1.0"

from .readers import ABSENT, Reader, Reading, file_sha256, folder_sha256, json_value, path_kind, text_count
from .rules import ALL_RULES
from .run import Attempt, Check, Run, resume, verify
from .types import (
    AttemptRefused,
    DoneproofError,
    ExpectationRefused,
    Finding,
    NotDone,
    RecordError,
    Report,
    Rule,
    RunError,
    ScanResult,
    Severity,
    Status,
    Verdict,
)

__all__ = [
    "__version__",
    "Run",
    "Attempt",
    "resume",
    "verify",
    "Check",
    "Report",
    "Status",
    "Reading",
    "Reader",
    "ABSENT",
    "path_kind",
    "file_sha256",
    "json_value",
    "text_count",
    "folder_sha256",
    "DoneproofError",
    "RunError",
    "ExpectationRefused",
    "AttemptRefused",
    "NotDone",
    "RecordError",
    "Severity",
    "Verdict",
    "Finding",
    "ScanResult",
    "Rule",
    "ALL_RULES",
]

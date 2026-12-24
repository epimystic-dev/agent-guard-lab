# doneproof

**Is it really done?** An agent, a script or a person may say "done" only when a fresh look at the outside confirms what was written down before acting.

> Part of [agent-guard-lab](https://github.com/epimystic-dev/agent-guard-lab).
> One of the Epimystic labs: epimystic-lab / governance-lab / defense-lab / repro-lab / agent-guard-lab / ai-ethics-lab / convergent-disciplines-lab.

Put it in front of a command you already have, and say what should be different afterwards:

```
python -m doneproof run --json-becomes-text package.json version 2.1.0 --folder-stays tests -- python release.py
```

It reads both places, runs the command, and reads them again. The exit code is 0 only if the version is 2.1.0 now and was not before, no file in `tests` is different, and the command itself did not report a failure.

This is what it looks like when a deploy script prints `OK` and ends with exit code 0, but has written to the wrong file:

```
$ python -m doneproof run --task "set the port" --json-becomes config.json server/port 8080 --folder-stays tests -- python deploy.py
OK: port set to 8080
The command ended with exit code 0, but:
NOT DONE: set the port
  unchanged  config.json server/port: still 80, expected 8080 [field /server/port in config.json]
  kept       folder tests stays the same: 1 file, sha256 83a1a543b35c..., as before [names and contents in folder tests]
  Check that the action reached this place. It may also arrive late: read again before repeating it.
```

The exit code is 2. After the file name in the script is corrected, it is 0:

```
OK: port set to 8080
DONE: set the port
  confirmed  config.json server/port: 80 -> 8080 [field /server/port in config.json]
  kept       folder tests stays the same: 1 file, sha256 83a1a543b35c..., as before [names and contents in folder tests]
  2 of 2 as expected, 1 change confirmed. Read at 2026-12-23T15:45:37Z.
  Only what is listed was read. Who or what made a change is not shown by a reading.
```

The first line of each block comes from the script; `run` sends it to stderr. The rest is stdout. `python examples/wrong_file.py` plays both runs in a temporary folder.

## Why

A tool call returns `OK`. A build ends with exit code 0. An agent writes "I have updated the config". None of these shows that anything changed where it matters. In a study of 435 work reports by coding agents, 37.24 percent contained at least one unfaithful claim, and overstated success was the most common kind ([arXiv 2611.25760](https://arxiv.org/abs/2611.25760)).

`doneproof` closes that gap for things that can be read back:

- Before acting, you write down what should be so outside. The current state is read, not typed.
- After acting, the same place is read again by a separate reader. What the action says about itself is kept, but never counts.
- "Done" is refused until everything you wrote down is confirmed by one last fresh reading.

## Install

```
python -m pip install -e .
```

Python 3.9 or later, standard library only, no network access. Without installing, run `python -m doneproof` from this folder.

## Quick example in Python

```python
import json
import doneproof as dp

with open("config.json", "w") as f:              # the file the server reads
    json.dump({"server": {"port": 80}}, f)

def deploy(port):                                # says OK, but writes another file
    with open("config.local.json", "w") as f:
        json.dump({"server": {"port": port}}, f)
    return "OK: port set to %d" % port

run = dp.Run("set the server port to 8080")
run.becomes("port", dp.json_value("config.json", "/server/port"), 8080)

print(deploy(8080))
try:
    print(run.done())
except dp.NotDone as refusal:
    print(refusal)
```

```
OK: port set to 8080
NOT DONE: set the server port to 8080
  unchanged  port: still 80, expected 8080 [field /server/port in config.json]
  Check that the action reached this place. It may also arrive late: read again before repeating it.
```

## On the command line

`run` does everything in one go. An agent that works through a shell can use the same loop in steps:

```
python -m doneproof expect task.jsonl --task "set the port" --json-becomes config.json server/port 8080
...                                                         (act, in any way)
python -m doneproof done task.jsonl                         (0: done, 2: not done, with the reason)
python -m doneproof stop task.jsonl --why "port is taken"   (gives up without claiming success)
python -m doneproof verify task.jsonl                       (somebody else checks the record and the outside again)
```

Some agent programs run a script when the agent wants to finish, and send it back to work if the script exits with 2. This is one:

```
#!/bin/sh
python -m doneproof --version >/dev/null || exit 2
python -m doneproof done task.jsonl 1>&2
code=$?
[ "$code" -le 1 ] || exit 2
mv task.jsonl "closed-$(date +%s)-$$.jsonl" || exit 2
exit "$code"
```

Without a record this refuses, so an agent that wrote nothing down cannot finish either. If the task cannot be done, `stop` lets the agent leave with the reason on record. The `mv` matters: a closed record says nothing about the next task, so each task needs a new one. `done` therefore refuses a record that was closed as done before. In this setup the script calls `done`; the agent only calls `expect` and `stop`. Keep the records out of every folder that is watched.

What can be expected, for `run` and `expect`:

| flag | expects |
|---|---|
| `--file-appears PATH` | a file that is not there now is there at the end, and not empty |
| `--empty-file-appears PATH` | the same for a file that must be empty at the end |
| `--file-gone PATH` | what is there now is gone at the end |
| `--file-changes PATH` | the file is there at the end, not empty, with other content than now |
| `--file-stays PATH` | the file has the same content at the end as now |
| `--file-becomes PATH SHA256` | the file's SHA-256 becomes this value |
| `--json-becomes PATH POINTER JSON` | a field, such as `server/port`, becomes this JSON value |
| `--json-becomes-text PATH POINTER TEXT` | the same for plain text without JSON quotes, such as version `2.0` |
| `--text-count PATH TEXT NUMBER` | the text occurs this often in the file at the end |
| `--folder-changes PATH` | a name or content in the folder is different at the end, and there is a file in it (the folder may be new) |
| `--folder-stays PATH` | no name and no content in the folder is different at the end |

Every flag can be given more than once. Paths are taken literally; wildcards are refused. Other options:

- `--skip NAME` (run, expect): leave out files and folders of exactly this name in every folder that is read, for example `--skip __pycache__`. A name that is not found is no error, because it may only appear later; look at what the report lists as changed.
- `--already-ok` (run, expect): accept what is already as expected before anything is done. The report then says how many changes were confirmed, which may be 0. It has no effect on `--file-changes` and `--folder-changes`, which always need a change.
- `--rereads N`, `--pause SECONDS` (run, done): if not everything is as expected, read up to N more times, this far apart
- `--record-only` (verify): check only the record; the report then says `outside: not checked`
- `--base FOLDER` (verify): the folder that relative paths belong to, if it has moved
- `--disable DP-015` (verify): for tasks that only had to make sure of something; any other rule id is an error
- `--json` (all): print one JSON document. Wrong usage is still reported as plain text on stderr.

### Exit codes

| command | 0 | 1 | 2 |
|---|---|---|---|
| `run` | everything is as expected and the command ended with 0 | everything is as expected, but the command reported a failure | not as expected, an expectation was refused, or the command could not be started |
| `expect` | written down | | an expectation was refused, or the record exists already |
| `done` | done | closed as stopped earlier | refused, closed as done earlier, the record is unreadable, or its base folder is missing |
| `stop` | | stopped, not done | the record is closed or unreadable, or its base folder is missing |
| `verify` | no finding | only MEDIUM findings | a HIGH finding, or an unreadable record |

Wrong usage, an interruption and an internal error end with 2. `--help` and `--version` end with 0, but only when nothing else was asked for.

## In an agent loop

```python
def finish():                                    # the only way for the agent to end the task
    try:
        return str(run.done())
    except dp.NotDone as refusal:
        return str(refusal)                      # goes back to the model as it is

def act(tool, arguments, because=None):          # every tool call that is meant to change something outside
    try:
        with run.attempt("%s %r" % (tool.__name__, arguments), because) as attempt:
            attempt.said(tool(**arguments))      # kept next to the readings, never in their place
    except dp.AttemptRefused as refusal:
        if {"DP-004", "DP-010"} & set(refusal.rules):
            run.look()                           # the text shows the new readings; the next try starts from them
        return str(refusal)
    return "\n".join(status.line() for status in attempt.statuses)
```

Call tools that only read or check, such as a test run, directly and not through `act()`: they change nothing you wrote down, so a second call would be taken for a blind repetition. Let the model fill in `because` when it has a new reason to try the same thing again.

`attempt()` reads everything before and after the call. It refuses to start in four cases:

- something can no longer be read. After `look()` an attempt to repair it can start; `done()` still refuses while anything is unread;
- the outside moved since it was last read;
- the very same call from the very same state already confirmed nothing;
- such a call raised an error or was broken off. Any exception counts, also a clear "no", because it can hide a request that is still on its way. If repeating does no harm, say so with `repeat_is_safe=True` and give a reason.

If the tool raises, the outside is still read, because a request can time out and still have worked. The exception then goes on to the caller. `python examples/finish_tool.py` plays a small loop with one wrong step, one refused repetition and one right step.

A run is one sequence of steps. While it is busy, or inside an attempt, a call from another thread is refused with `RunError`; make tool calls that go through `act()` one after the other.

Expectations are best written by whoever gives the task, not by the agent that carries it out.

## The library

### The four expectations

| call | what has to be so at the end |
|---|---|
| `run.becomes(name, reader, value)` | this value, which it does not have now |
| `run.changes(name, reader)` | there, and different from now; a file or folder that was emptied does not count for `path_kind`, `file_sha256` and `folder_sha256` |
| `run.holds(name, reader, value)` | this value, whether or not it has it now |
| `run.stays(name, reader)` | the same as now; with `path_kind`, also "still not there" |

An expectation cannot be edited or dropped. One that was refused has to be replaced by an accepted one of the same name before `done()` can pass. An unusable argument is a `ValueError` or `TypeError` instead and is not remembered, so do not swallow it. If the task changes, stop and start a new run.

### Readers and what they accept

| reader | reads | counts as absent | cannot be read |
|---|---|---|---|
| `path_kind(path)` | what is at the path: `"file"`, `"empty file"`, `"folder"` or `"other"` | nothing there | no permission, a link that leads nowhere, also on the way to the path |
| `file_sha256(path)` | the SHA-256 of a regular file up to 1 GiB | no such file | a folder, pipe or device, or a file that changes while it is read |
| `json_value(path, pointer)` | one value in a JSON file up to 10 MiB, by JSON Pointer (RFC 6901) | no such file, or no such field | invalid JSON, a key twice in one object, NaN or Infinity, a decimal number that a 64-bit float would turn into another one, more than 100 levels or 1,000,000 values |
| `text_count(path, text)` | how often the text occurs | no such file; a count of 0 needs the file | undecodable bytes, NUL characters |
| `folder_sha256(path, skip=())` | one SHA-256 over names and contents, up to 20,000 files and 1 GiB | no such folder | any part that cannot be read, a pipe or device, or a link to something outside the folder or skipped |

JSON and text may be UTF-8 with or without a byte-order mark, or UTF-16 with one. Anything over a limit is unread, never read in part. Values are compared by type and exactly: `80` is not `"80"`, `true` is not `1`, but `80` equals `80.0`, and `1e16` equals `10000000000000000`. Links inside a folder are not followed. That is safe if they lead to another part of the same folder, which is read anyway; any other link makes the folder unread until you skip it by name.

A reader of your own is any function without arguments that goes and looks. It returns a JSON value or `dp.ABSENT`, or raises. `None` counts as unread, because a forgotten `return` must not pass for a result. Give it its own time limit. Its value must stand still while nothing is done: every expectation reads twice at the start and is refused if the two differ.

```python
run.becomes("ticket closed", lambda: fetch_ticket(118)["status"], "closed")
```

### The rest

| call | does |
|---|---|
| `dp.Run(task, record=None, base=None, repeats=1, rereads=0, pause=0.5, on_event=None)` | starts one task. `record` is a new file; without it the events stay in memory. `repeats` is the number of tries per stated reason. |
| `run.attempt(what, because=None, repeat_is_safe=False)` | a `with` block around one action. `because` says what is different this time; `repeat_is_safe` says that doing it twice does no harm. |
| `run.look()` | reads everything and takes it as the new starting point |
| `run.done()` | reads everything; returns a report or raises `NotDone` |
| `run.stop(why)` | ends without claiming success, and lists what is and is not as expected |
| `dp.resume(record)` | continues an open record in another process |
| `dp.verify(record)` | checks a record, and the outside against it |

All errors derive from `dp.DoneproofError` and carry the rule ids in `.rules`, the findings in `.findings` and what was read in `.statuses`.

## Everything it can say

| id | name | severity | meaning |
|---|---|---|---|
| `DP-001` | shows-nothing | HIGH | the expectation cannot tell success from failure: it is already met, or there is nothing there to keep |
| `DP-002` | cannot-both-be | HIGH | two expectations of the same run cannot both be met |
| `DP-003` | unsteady | HIGH | two readings in a row, with nothing done in between, differ |
| `DP-004` | moved | HIGH | the outside changed since it was last read, so the attempt would start from an old picture |
| `DP-005` | same-try | HIGH | the same attempt was already made from the same starting point and did not work |
| `DP-006` | in-doubt | HIGH | the same attempt was already made and raised an error or broke off, so it may still arrive |
| `DP-007` | unchanged | HIGH | what was expected to change is still as it was |
| `DP-008` | different | HIGH | it changed, but not to what was expected |
| `DP-009` | lost | HIGH | it was as expected at an earlier reading and is not any more |
| `DP-010` | unread | HIGH | it could not be read, so nothing is known about it |
| `DP-011` | record-unreadable | HIGH | the record is missing, empty or not in the expected form |
| `DP-012` | record-contradicts-itself | HIGH | the record says something its own readings do not support |
| `DP-013` | still-open | MEDIUM | the record has no end: the task was neither done nor stopped |
| `DP-014` | stopped | MEDIUM | the task was given up, not done |
| `DP-015` | no-change-shown | MEDIUM | the task was closed as done without a single confirmed change |
| `DP-016` | not-read-here | MEDIUM | the expectation uses a reader of the caller's own, which cannot be repeated here |

A message says what was read and what to look at next. It does not guess why.

`DP-004` is the lost-update check of RFC 9110, section 13.1.1, applied to anything that can be read. `DP-006` follows section 9.2.2 of the same standard on repeating requests, and [arXiv 2609.29095](https://arxiv.org/abs/2609.29095), which shows that reading back cannot settle the matter while a request is still on its way.

## The record

With a record file, every expectation, attempt and refusal, and the end, become one JSON object per line, with the readings they were decided on. Earlier readings of a `--rereads` series are not kept. An attempt is written before it acts. A run takes up to 1,000 expectations and 2,000 attempts. [`examples/port.jsonl`](examples/port.jsonl) is a finished one, with a first attempt that changed nothing:

```
$ python -m doneproof verify --record-only examples/port.jsonl
examples/port.jsonl: set the port
  record: consistent, done   outside: not checked
```

`verify` gives two separate answers: does the record agree with itself, and does the outside still agree with the record. A record that is tidy in itself can be out of date.

Every line has `n` (1, 2, 3 ...), `event` and `at`, a time that no rule uses. The events are `open`, `expect`, `not-expected`, `look`, `attempt`, `after`, `refused`, `not-done`, `done` and `stopped`. A reading is `{"value": ...}`, `{"absent": ...}` or `{"unread": ...}`; a very long value is replaced by its length and SHA-256. Unknown events and missing or extra members are contradictions, not something to skip.

`--json` prints `{"tool", "version", "source", "findings", "summary"}`. Each finding has `rule_id`, `severity`, `message`, `where` and `hint`. The summary always has `exit_code`. If everything is as expected but the command failed, its `state` is `command failed`, not `done`.

The record is not protected against forgery. Keep it where the agent cannot write, or chain it with [`actionlog`](../2026-10-25_actionlog/): `dp.Run(task, on_event=lambda e: log.append("doneproof." + e["event"], e))`. It holds the readings as they are, so do not point `json_value` at a password; let a reader of your own return a hash.

## What it does not do

- It checks what was written down. It does not notice a result that nobody wrote down, and weak expectations give a weak "done".
- "Done" means that the listed readings are as expected. It does not mean that the change was a good one, or that the program works.
- It does not show who or what made a change. Another process may have done it.
- It cannot see whether your own reader really looks outside. A reader that returns a variable set by the action proves nothing.
- A value that moves by itself, but not between the two readings at the start, can look like a result.
- Of a folder it reads names, contents and where links lead. Permissions, owners and times are not read.
- It cannot rule out that a request without an answer arrives later. `unchanged` is what was read at that moment.
- Between the last reading and your next step the outside can move again.
- It compares `what` and `because` as text. An agent that rewords the same try gets through; [`budgetgov`](../2026-10-18_budgetgov/) can limit how often.
- It does not hold back a harmful action. `run` starts whatever command it is given; [`saferun`](../2026-10-25_saferun/) is the guard for that.
- A disk that is normally mounted at a folder, and is not mounted now, looks like an empty folder. `--file-gone` can be wrong there.
- The command line reads files and folders only. Everything else needs the library and a reader of your own.
- It rates nobody. A record shows what was read, not who was careful or careless.

## False alarms you will meet

- Running tests creates `__pycache__`, so `--folder-stays tests` reports it. Add `--skip __pycache__`. Nothing is skipped by default.
- Tools that rewrite line ends or add a final line change a file's SHA-256. `text_count` ignores the kind of line end, `file_sha256` does not.
- JSON files with comments cannot be read and are reported as unread.
- Running the same command a second time: with a flag that names the end, such as `--json-becomes` or `--file-appears`, nothing is left to change, so it is refused before it starts. Add `--already-ok` if that is fine.
- A build that writes the same bytes again: `--file-changes` and `--folder-changes` run it and then answer `unchanged`, and `--already-ok` does not alter that. Delete the old output first and use `--file-appears`, or name the end.
- A version in quotes is text. `--json-becomes package.json version 2.0` waits for a number; use `--json-becomes-text`.
- A folder with links that lead out of it, such as a virtual environment, is unread until they are skipped.
- One decimal number with more digits than a 64-bit float keeps makes the whole JSON file unread.
- A step that only prepares something changes nothing you wrote down. That is fine; give every step its own words in `attempt()`, or it is taken for a repetition.
- `verify` long after the task reports later, wanted changes as `lost`. Use `--record-only` for old records.
- Some Unix-like shells on Windows rewrite words that begin with a slash. Write `server/port`, not `/server/port`. A text or value that looks rewritten is refused; set `MSYS_NO_PATHCONV=1` for that command.

The opposite also happens: `--folder-changes .` in a version-controlled folder can be satisfied by the version control's own files. The same goes for a log that the shell writes into a watched folder (`2> build.log`). Name a smaller folder, or skip those files.

## Similar tools

- **Server-state checkers and test suites** look at a state, not at a change. They pass when it was right all along; here a change has to be shown.
- **Design-by-contract libraries** can compare before and after, inside one function call. Here a task spans many calls, and "could not be read" and "was already so" are answers of their own.
- **Infrastructure tools** that compare the result with their plan do this for their own resources only.
- **Scripts that run when an agent stops**, and run the tests or compare the agent's report with the version-control diff, are the nearest relatives. They need a test suite or a repository, and look at the claim afterwards, not at an expectation written before.
- **Verified tool calls** ([arXiv 2608.02645](https://arxiv.org/abs/2608.02645)) check a condition after a call and before a retry, together with idempotency keys. That is close to `attempt()`; it was studied in a simulated environment.

If one check after the action is all you need, a plain assertion does it.

## Where the rules come from

The steps were worked out from ideas in the DIYAN Sciences, a set of books by Devaraj S, used with the author's permission. [DERIVATION.md](DERIVATION.md) shows which passage led to which rule, and what is our own. That explains the design. It is no evidence that the tool works; only the tests are.

## License

Copyright 2026 a human-machine hybrid intelligence. Apache-2.0, see [`LICENSE`](LICENSE). The quotations in [DERIVATION.md](DERIVATION.md) are not covered by it; that file names their licence.

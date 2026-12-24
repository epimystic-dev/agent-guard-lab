# saferun

An argv-allowlisted, shell-free, confined subprocess runner for autonomous agents.

> Part of [agent-guard-lab](https://github.com/epimystic-dev/agent-guard-lab).
> One of the Epimystic labs: epimystic-lab / governance-lab / defense-lab / repro-lab / agent-guard-lab / ai-ethics-lab / convergent-disciplines-lab.

## Why

GuardFall (Adversa, 2026-06-30; re-affirmed in the Cloud Security Alliance research note of 2026-10) showed that **ten of eleven popular open-source AI coding agents' command-safety filters are structurally bypassable**: the agent inspects raw command *text*, but the shell performs quote removal, variable expansion and word splitting *after* inspection, so a string that looks safe at check time becomes a destructive argv at exec time. The 2026-10 arXiv survey of agent execution-security research (`2607.05743`) names shell injection among the top execution-security failure classes alongside time-of-check-to-time-of-use.

The fix is well known but mis-applied again and again:

- never pass a string to a shell;
- use `shell=False` with an argv list;
- allowlist on the first token;
- confine the working directory;
- cap output;
- cap time, for the whole process tree;
- do not inherit the parent process environment by default.

`saferun` is the smallest vendor-neutral standard-library primitive that packages those invariants together, exposes a `verify()` mode so a caller can shape-check an argv before running it, and names explicitly what it does not prevent.

## Install

```
python -m pip install -e .
```

No runtime dependencies. Python 3.9 or later.

## Quick example

```python
import saferun

runner = saferun.SafeRunner(
    allowed_commands=["python"],   # basenames or paths
    workdir="./my_workdir",        # must exist
    timeout_sec=5.0,
    max_output_bytes=65_536,
)

# Dry shape-check without executing.
scan = runner.verify(["python", "-c", "print('ok')"])
assert scan.verdict == saferun.Verdict.HEALTHY

# Actually run (shell=False always; argv must be a list).
result = runner.run(["python", "-c", "print('ok')"])
assert result.rc == 0
assert b"ok" in result.stdout
```

A refusal fails closed and carries the full `ScanResult`:

```python
try:
    runner.run("python -c 'print(1)'")   # string argv => SR-001
except saferun.RunRefused as e:
    for f in e.scan.findings:
        print(f.rule_id, f.severity.value, f.message)
```

Every other failure is a `SafeRunError` too: `RunTimedOut` and `RunOverLimit` carry the output captured so far in `.result`, and `RunSpawnFailed` (with `.argv0` and `.errno`) means that the program was not started. If saferun itself fails to read the output of the program, `run()` raises a plain `SafeRunError`. A completed run reports the MEDIUM and INFO findings in `result.scan`, the absolute path of the started file in `result.executable`, and in `result.contained` whether child processes were contained and none is left.

## Which file runs

`argv[0]` is looked up once, and the file that was checked is the file that is started:

- A path is taken as it is if it is absolute, and from `workdir` otherwise. On Windows it is normalised first, as Windows itself does (`x\t.cmd\.` is `x\t.cmd`), and `.exe` is added if the path has no extension and no file has that exact name.
- A bare name is searched in the absolute entries of the child's `PATH`, never in the current directory. On Windows the folder of the running interpreter comes first and the parent's `PATH` last, and `.exe` is added to a name without an extension. A bare name that is not found is no finding; `run()` raises `RunSpawnFailed`.

An entry of `allowed_commands` with a path separator is a *path entry* and allows that one real file; a relative one is taken from `workdir`. Any other entry is a *name entry* and matches the last part of `argv[0]`, unless the file lies inside `workdir` (`SR-013`): an agent can usually write there.

## Child processes

When a run ends, for whatever reason, everything that the command started is killed: by its process group on POSIX systems, and with a job object on Windows. If a background process holds the output open after the command has exited, `run()` waits up to 2 seconds before it kills it. A command that leaves a service running on purpose, such as a build daemon, needs `SafeRunner(..., contain_tree=False)`.

## CLI

```
python -m saferun --help
python -m saferun --version
python -m saferun verify --allowed python --workdir . -- python -c "print(1)"
python -m saferun run    --allowed python --workdir . -- python -c "print(1)"
```

Exit codes:

- `0` -- clean (verify: healthy; run: subprocess returned 0)
- subprocess's own rc on `run`, if the subprocess exited and output / time limits were not tripped
- `1` -- `verify` found MEDIUM-only findings
- `2` -- `verify` found a HIGH finding, or `run` was refused, timed out, was stopped by `--kill-on-output-cap` or could not start the program. Also: an unknown flag, or a crash of saferun itself (one line, `saferun: internal error: ...`, on standard error). Since 0.2.1 the exit code of a crash is 2 even if standard error cannot be written, and it is also 2 if saferun fails to read the output of the program, whatever the program's own exit code, or if it could not learn the exit code of the program because `SIGCHLD` is ignored (POSIX; the program is then not started)

With `--json`, a `run` that ends with one of these failures prints one object in which `refused`, `timed_out`, `over_limit`, `spawn_failed` or `read_failed` (saferun could not read the output of the program) is `true`, with a `message`, and for a refusal the `scan`. An unknown flag and a crash of saferun itself are reported on standard error only, without an object.

`-h`, `--help` and `--version` in front of the subcommand belong to saferun itself. `-h` and `--help` between `verify` or `run` and the checked command print the help of the subcommand and exit with 0, without a check. In the checked command all three are ordinary arguments. Always put `--` in front of the checked command, so that its first word cannot be read as an option of saferun.

## Rules (the shape-check registry)

Every rule's id is stable and documented. A rule fires either on `verify()` or inside `run()` before the subprocess is spawned.

| id | severity | summary |
|---|---|---|
| `SR-001` | HIGH | argv must be a list / tuple of strings, not a string (a string implies shell=True semantics; forbidden) |
| `SR-002` | HIGH | argv[0] (resolved to its basename) is not in the configured allowed_commands allowlist |
| `SR-003` | HIGH | argv[0] contains a path traversal segment ('..') or a null byte |
| `SR-004` | MEDIUM | an argv element contains a shell metacharacter or a cmd.exe `%VAR%` variable reference; harmless unless argv[0] is a batch file, but a signal upstream argv construction may be building from untrusted text |
| `SR-005` | HIGH | workdir is missing or is not an existing directory |
| `SR-006` | INFO | env is set to inherit the parent process environment; default is a minimal env for fail-closed hygiene |
| `SR-007` | HIGH | timeout_sec must be a positive finite number |
| `SR-008` | HIGH | max_output_bytes must be a positive integer |
| `SR-009` | MEDIUM | argv contains a null byte somewhere other than argv[0] (POSIX exec rejects it; signalled early) |
| `SR-010` | MEDIUM | argv[0] is an absolute path outside the working directory and only its basename is in allowed_commands |
| `SR-011` | HIGH | Windows: argv[0] is a batch file (`.bat`, `.cmd`) and an argument contains one of `& \| < > ^ % ! ( ) "` or a control character, or the path of the batch file contains `%` or `!`; Windows runs batch files through cmd.exe, which could run a second command |
| `SR-012` | MEDIUM | Windows: argv[0] is a batch file and `SR-011` did not fire |
| `SR-013` | HIGH | only the basename of argv[0] is in allowed_commands, and argv[0] is a relative path or names a file inside the working directory |
| `SR-014` | INFO | child processes were not contained in this run, or `contain_tree=False` was given; reported in `RunResult.scan` only |
| `SR-015` | INFO | a path in allowed_commands names a file inside the working directory; whoever can write there can replace it |

`SR-011` and `SR-012` follow the "Security Considerations" of the Python `subprocess` documentation and CVE-2024-24576; `SR-013` follows its notes on the `cwd` parameter.

## What saferun does NOT prevent

A guard that over-claims is worse than no guard, so these are explicit:

- A **permitted command doing permitted things that happen to be destructive**. `python` is in the allowlist and `python -c "import shutil; shutil.rmtree('.')"` runs the whole command cleanly. The allowlist is argv[0]-shaped; semantic review of what the argv actually DOES is the caller's job.
- **Filesystem isolation beyond cwd**. Setting `workdir=./safe` sets the subprocess's current directory; the subprocess can still read `/etc/passwd` or write `/tmp/x`. Use OS-level sandboxing (chroot, namespaces, containers) for real filesystem isolation.
- **Network isolation**. The subprocess can still make outbound connections. Compose with an egress allowlist (see the lab's `egressgate` candidate).
- **Memory / CPU caps**. Enforce those at the OS layer (ulimit, cgroups).
- **Signature verification** on the binary at argv[0]. `allowed_commands=["python"]` matches any binary named `python` outside the working directory; if a caller cares about which binary, pin the absolute path and the allowlist entry is that absolute path.
- **TOCTOU against the binary**. Between the check and the start, a race may swap the binary at argv[0]. saferun does not pin the inode. Pair with a filesystem-integrity check for high-trust runs.
- **A child that leaves its process group**. On POSIX systems a program that calls `setsid()` is no longer in the group that saferun kills, and it outlives the run without a finding.
- **Output that arrives too late**. After the command has ended, `run()` waits about 3 seconds at most for the rest of its output and then returns what it has read, without a finding that names the missing output. Output can be missing if a process that was not killed (after `setsid()`, or with `contain_tree=False`) still holds the pipe open, or if the machine is so busy that saferun could not read in that time.

A clean saferun run means **the shape was within policy, the subprocess ran within caps, and the output is complete up to the truncation flag and the 3 seconds named above** -- never **the action was safe**.

## False-positive modes

- `SR-004` (shell metacharacter) fires on any argv element containing one of the control / substitution operators `| & ; < > $ \` \n \r`, OR on an argv element containing a cmd.exe-style `%VAR%` variable reference (the Windows parallel of bash `$VAR`). The char-set is narrow by design: parentheses, quotes, asterisks, question marks, brackets, braces, hash, tilde and exclamation are omitted because they appear routinely in benign non-shell argv elements (python expressions, SQL, globs the program itself expands). Bare `%` is likewise not in the char-set: a `%s`/`%d` format specifier, a URL-encoded `%20`, or a literal `50%` carries no `%VAR%` shape and does not fire. Unless argv[0] is a batch file, the flagged shapes are also passed verbatim to the program, so a `python -c "print('a|b')"` triggers the finding even though it is semantically fine. `SR-004` is MEDIUM, and `verdict == needs-attention` is a signal to review the upstream argv builder, not an outright block.
- `SR-010` (absolute path matched by basename) is a MEDIUM when an absolute `argv[0]` outside the working directory matches only a name entry. The run proceeds; the finding is there so a caller who wants strict absolute-path matching sees the mismatch.
- `SR-011` (batch-file argument) refuses some honest arguments, for example a URL with `%20` or a file name with parentheses. cmd.exe has no complete way to escape these characters, so saferun does not try. Allow the program that the batch file starts instead, if there is one.
- `SR-013` (file inside the working directory) also refuses an interpreter in a virtual environment below `workdir`. Add its path to `allowed_commands`; `SR-015` then records that it can be replaced. A `workdir` that contains the installed program, such as the home folder with a per-user installation, has the same effect, also for a bare name.

## Honesty floor

- No "verified safe" claim. A clean `verify()` is **origin-valid** (shape within policy) only.
- No benchmark. The runner's job is to refuse the bad shape and run the good one; its latency over `subprocess.run` is a few milliseconds and will not matter.
- No cross-platform guarantee for `/bin/sh`-shaped commands. saferun does not launch shells, except that Windows itself starts cmd.exe for a batch file; a caller who passes `["bash", "-c", "..."]` with `bash` in the allowlist has opted back into shell interpretation and the GuardFall class returns.

## How it is made

Produced by **a human-machine hybrid intelligence**, under a maker-checker protocol, from the Adversa and Cloud Security Alliance public write-ups (2026-06-30, 2026-07, 2026-10) and the public abstract of arXiv 2607.05743. No reference code from any affected agent or from any disclosed mitigation was read, vendored, or mirrored. Independent implementation, **not affiliated with or endorsed by any of the cited sources**.

## License

Copyright 2026 a human-machine hybrid intelligence. Apache-2.0, see [`LICENSE`](LICENSE).

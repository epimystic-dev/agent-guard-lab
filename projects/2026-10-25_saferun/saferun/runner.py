"""The SafeRunner.

A single class holds the configuration (allowlist, workdir, timeout,
output cap, env policy) and provides two entry points:

- ``verify(argv)``   returns a ScanResult, raises nothing
- ``run(argv)``      returns a RunResult or raises RunRefused /
                     RunTimedOut / RunOverLimit / RunSpawnFailed, or
                     SafeRunError if output was lost while reading it

Design points worth stating up front:

- shell=False, always. The runner never accepts a string argv, never
  calls out to /bin/sh or cmd.exe. If a caller wants a shell, they do
  not get it here. Windows itself starts cmd.exe for a batch file;
  the shape check refuses arguments that cmd.exe would interpret.

- Allowlist on argv[0]. A basename in ``allowed_commands`` matches the
  last part of argv[0]; a path matches the same real file. argv[0] is
  looked up once, never in the current directory, and the file that
  was checked is the file that is started.

- Fail-closed on shape errors. Any HIGH finding from ``shape_check``
  refuses the run. The caller gets a ``RunRefused`` carrying the full
  ScanResult.

- Hard timeout and output caps. The subprocess is read in a separate
  thread so a stream that passes the cap can be stopped without
  waiting for the process to exit.

- The whole process tree ends with the run. The subprocess is the
  leader of its own session on POSIX systems and in a job object on
  Windows. ``contain_tree=False`` turns that off.

- Minimal env by default. Only ``PATH`` is set, to a conservative
  default per platform. A caller who needs ``PATH`` extensions sets
  ``env={'PATH': ...}``; a caller who really wants the parent
  environment sets ``env_passthrough=True`` and takes the SR-006
  finding.
"""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .rules import (
    _finding,
    check_and_resolve,
    child_search_path,
    is_batch_file,
)
from .types import (
    RunOverLimit,
    RunRefused,
    RunResult,
    RunSpawnFailed,
    RunTimedOut,
    SafeRunError,
    ScanResult,
    Severity,
)


_DEFAULT_PATH_POSIX = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
_DEFAULT_PATH_WINDOWS_FALLBACK = r"C:\Windows\system32;C:\Windows"


def _default_env() -> Dict[str, str]:
    if os.name == "nt":
        # Keep whatever %SystemRoot% is, so system DLL resolution works,
        # then compose a PATH from the standard Windows subdirs.
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        path = ";".join([
            os.path.join(system_root, "system32"),
            system_root,
        ])
        return {
            "SystemRoot": system_root,
            "PATH": path,
            "ComSpec": os.environ.get(
                "ComSpec", os.path.join(system_root, "system32", "cmd.exe"),
            ),
        }
    return {"PATH": _DEFAULT_PATH_POSIX}


def _popen_args(arglist: List[str], target: str) -> Union[List[str], str]:
    if os.name == "nt" and is_batch_file(target):
        # cmd.exe looks at the command line, not at ``executable``: it
        # would search a bare name in the working directory first. Give
        # it the checked file. It also removes the outermost quotes, so
        # the whole line needs a pair of its own.
        return '""' + target + '" ' + subprocess.list2cmdline(
            arglist[1:]) + '"'
    return arglist


class _ProcessTree:
    """A started subprocess together with everything it starts."""

    def __init__(
        self, args: Union[List[str], str], contain: bool, **popen_kwargs: Any,
    ) -> None:
        self._job: Any = None
        self.contained = False
        self.killing = False
        if contain and os.name == "nt":
            try:
                from ._winjob import Job
                self._job = Job()
            except (ImportError, AttributeError, OSError):
                pass  # go on without containment; SR-014 reports it
        try:
            if self._job is not None:
                self.proc = self._job.start(args, **popen_kwargs)
                self.contained = self._job.assigned
            else:
                self.contained = contain and os.name != "nt"
                self.proc = subprocess.Popen(  # noqa: S603 (allowlist enforced)
                    args, start_new_session=self.contained, **popen_kwargs,
                )
        except BaseException:
            self.close()
            raise

    def kill_tree(self) -> bool:
        """Kill the subprocess and everything it started; return True
        if nothing is left. Without containment only the direct child
        is killed, and the result is False."""
        self.killing = True
        gone = False
        if self.contained:
            if self._job is not None:
                gone = self._job.terminate()
            else:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                    gone = True
                except ProcessLookupError:
                    gone = True
                except PermissionError:
                    pass
        try:
            self.proc.kill()
        except OSError:
            pass
        return gone

    def close(self) -> None:
        if self._job is not None:
            self._job.close()


def _exit_code_is_lost() -> bool:
    """True if SIGCHLD is ignored, which a process inherits from its
    parent. POSIX systems then drop the exit code of a child, and the
    subprocess module reports 0 for it."""
    sigchld = getattr(signal, "SIGCHLD", None)  # not on Windows
    return (sigchld is not None
            and signal.getsignal(sigchld) == signal.SIG_IGN)


def _join(threads: Sequence[threading.Thread], seconds: float) -> None:
    deadline = time.monotonic() + seconds
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))


class SafeRunner:
    """Policy-carrying runner. One instance per policy.

    Construction never spawns anything; call ``run()`` to execute,
    ``verify()`` for a dry shape check.
    """

    def __init__(
        self,
        allowed_commands: Sequence[str],
        workdir: str,
        timeout_sec: float = 5.0,
        max_output_bytes: int = 65_536,
        env: Optional[Dict[str, str]] = None,
        env_passthrough: bool = False,
        kill_on_output_cap: bool = False,
        contain_tree: bool = True,
    ) -> None:
        if isinstance(allowed_commands, (str, bytes)):
            raise TypeError(
                "allowed_commands must be a list / tuple of strings, "
                "not a string"
            )
        self.allowed_commands: Tuple[str, ...] = tuple(allowed_commands)
        self.workdir: str = workdir
        self.timeout_sec: float = float(timeout_sec)
        self.max_output_bytes: int = int(max_output_bytes)
        self._explicit_env: Optional[Dict[str, str]] = (
            None if env is None else dict(env)
        )
        self.env_passthrough: bool = bool(env_passthrough)
        self.kill_on_output_cap: bool = bool(kill_on_output_cap)
        self.contain_tree: bool = bool(contain_tree)

    # ---- public API ----

    def verify(self, argv: Any) -> ScanResult:
        return self._check(argv, self._compose_env())[0]

    def run(self, argv: Any) -> RunResult:
        if not isinstance(argv, (str, bytes)):
            # Check and start the same words, also for an iterator.
            try:
                argv = list(argv)
            except TypeError:
                pass  # SR-001 reports it
        env = self._compose_env()
        scan, target = self._check(argv, env)
        for f in scan.findings:
            if f.severity == Severity.HIGH:
                raise RunRefused(scan=scan, message=f.message)

        # argv is now a valid list of strings; shape_check already
        # established that.
        arglist = list(argv)
        argv_t = tuple(arglist)

        if target is None:
            raise RunSpawnFailed(
                "program '" + arglist[0] + "' was not found",
                argv0=arglist[0], errno=errno.ENOENT,
            )

        if _exit_code_is_lost():
            raise RunSpawnFailed(
                "program '" + arglist[0] + "' was not started: SIGCHLD "
                "is ignored in this process, so the exit code of the "
                "program could not be read",
                argv0=arglist[0],
            )

        start = time.monotonic()
        try:
            tree = _ProcessTree(
                _popen_args(arglist, target),
                contain=self.contain_tree,
                executable=target,
                cwd=self.workdir,
                env=env,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                close_fds=True,
            )
        except (OSError, ValueError, TypeError) as e:
            raise RunSpawnFailed(
                "program '" + arglist[0] + "' could not be started: "
                + str(e),
                argv0=arglist[0], errno=getattr(e, "errno", None),
            ) from e
        proc = tree.proc

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        stdout_trunc = {"flag": False}
        stderr_trunc = {"flag": False}
        cap_kill_flag = {"flag": False}
        reader_errors: List[Exception] = []

        kill_on_cap = self.kill_on_output_cap

        def _reader(stream, buf, trunc):
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    remaining = self.max_output_bytes - len(buf)
                    if remaining <= 0:
                        trunc["flag"] = True
                        if kill_on_cap and proc.poll() is None:
                            cap_kill_flag["flag"] = True
                            tree.kill_tree()
                        continue
                    if len(chunk) > remaining:
                        buf.extend(chunk[:remaining])
                        trunc["flag"] = True
                        if kill_on_cap and proc.poll() is None:
                            cap_kill_flag["flag"] = True
                            tree.kill_tree()
                    else:
                        buf.extend(chunk)
            except Exception as e:
                # A pipe may break when the process is killed. Anything
                # else means that output is lost; run() reports it.
                if not (tree.killing and isinstance(e, (OSError, ValueError))):
                    reader_errors.append(e)
            finally:
                # Only here: on Windows, closing a pipe that a thread
                # is still reading blocks until the last writer exits.
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(
            target=_reader, args=(proc.stdout, stdout_buf, stdout_trunc),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_reader, args=(proc.stderr, stderr_buf, stderr_trunc),
            daemon=True,
        )

        killed = False
        timed_out = False
        contained = False
        try:
            t_out.start()
            t_err.start()
            try:
                proc.wait(timeout=self.timeout_sec)
            except subprocess.TimeoutExpired:
                tree.kill_tree()
                killed = True
                timed_out = True
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    # Last-resort: cannot do more than kill() + wait().
                    pass

            # Let the readers finish, then stop whatever the subprocess
            # left behind; it may still hold the pipes open.
            _join((t_out, t_err), 2.0)
            contained = tree.kill_tree()
            _join((t_out, t_err), 1.0)
        except BaseException:
            tree.kill_tree()
            raise
        finally:
            tree.close()

        if cap_kill_flag["flag"]:
            killed = True

        elapsed = time.monotonic() - start

        if not contained:
            scan = ScanResult(
                findings=scan.findings + (_finding(
                    "SR-014",
                    "contain_tree=False; programs that the subprocess "
                    "started may still be running"
                    if not self.contain_tree else
                    "programs that the subprocess started could not be "
                    "contained and may still be running",
                    where="contain_tree",
                ),),
                verdict=scan.verdict,
            )

        rc = proc.returncode if proc.returncode is not None else -1
        result = RunResult(
            argv=argv_t,
            rc=rc,
            stdout=bytes(stdout_buf),
            stderr=bytes(stderr_buf),
            stdout_truncated=stdout_trunc["flag"],
            stderr_truncated=stderr_trunc["flag"],
            elapsed_sec=elapsed,
            killed=killed,
            executable=target,
            contained=contained,
            scan=scan,
        )

        # The cap-kill flag takes precedence: it names a definite
        # policy refusal rather than a time budget.
        if cap_kill_flag["flag"] and self.kill_on_output_cap:
            raise RunOverLimit(
                "subprocess killed on output cap: "
                + "stdout_truncated="
                + str(stdout_trunc["flag"])
                + " stderr_truncated="
                + str(stderr_trunc["flag"]),
                result=result,
            )

        if timed_out:
            raise RunTimedOut(
                "subprocess exceeded timeout_sec="
                + str(self.timeout_sec)
                + " and was killed",
                result=result,
            )

        if reader_errors:
            e = reader_errors[0]
            raise SafeRunError(
                "the output of the subprocess could not be read: " + ascii(e)
            ) from e

        return result

    # ---- internals ----

    def _check(
        self, argv: Any, env: Dict[str, str],
    ) -> Tuple[ScanResult, Optional[str]]:
        return check_and_resolve(
            argv=argv,
            allowed_commands=self.allowed_commands,
            workdir=self.workdir,
            timeout_sec=self.timeout_sec,
            max_output_bytes=self.max_output_bytes,
            env_passthrough=self.env_passthrough,
            search_path=child_search_path(env),
        )

    def _compose_env(self) -> Dict[str, str]:
        if self.env_passthrough:
            env = dict(os.environ)
            if self._explicit_env is not None:
                env.update(self._explicit_env)
            return env
        if self._explicit_env is not None:
            env = dict(self._explicit_env)
            if os.name == "nt" and not any(
                isinstance(k, str) and k.upper() == "SYSTEMROOT"
                for k in env
            ):
                # Many Windows programs do not start without it.
                env["SystemRoot"] = os.environ.get(
                    "SystemRoot", r"C:\Windows",
                )
            return env
        return _default_env()

"""An advisory lock that keeps two writers out of one file.

The lock is held on a separate file, ``<path>.lock``, which stays in
place after use: deleting it would let two writers lock two different
files of the same name. The operating system drops the lock when the
process ends, so a crashed writer never blocks the next one.

It binds only programs that use this class, and it is meant for local
disks; network file systems may ignore it.
"""

from __future__ import annotations

import errno
import os
import time
from typing import Optional

try:
    import fcntl
except ImportError:
    fcntl = None
    import msvcrt


_FIRST_PAUSE = 0.001
_LONGEST_PAUSE = 0.05

# What the two calls below report when somebody else holds the lock.
_BUSY = (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK)


def _try_lock(fd: int) -> bool:
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    except OSError as e:
        if e.errno in _BUSY:
            return False
        raise
    return True


class FileLock:
    """Exclusive lock on ``<path>.lock``, for use in a with statement.

    Raises TimeoutError if the lock is not free within ``timeout``
    seconds. One object serves one holder at a time; threads that
    share it need their own lock around it.
    """

    def __init__(self, path: str, timeout: float) -> None:
        self._path = path + ".lock"
        self._timeout = timeout
        self._fd: Optional[int] = None

    def acquire(self) -> None:
        deadline = time.monotonic() + self._timeout
        fd = os.open(self._path, os.O_RDWR | os.O_CREAT, 0o666)
        pause = _FIRST_PAUSE
        try:
            while not _try_lock(fd):
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError(
                        "no lock on " + self._path + " within "
                        + str(self._timeout) + " s"
                    )
                time.sleep(min(pause, left))
                pause = min(pause * 2, _LONGEST_PAUSE)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, *exc_info) -> None:
        self.release()

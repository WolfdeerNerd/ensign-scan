"""Single-run lock: only one Ensign that writes to the database at a time.

Why it matters: a scheduled service and a manual run can overlap (systemd
won't start a second copy of the same service, but it knows nothing about a
copy you launched yourself). Two scans at once would hash and scan the same
files twice and compete for the SQLite write lock.

Mechanism: flock(2) on a small file in the data directory. The kernel drops
the lock the moment the holding process exits for any reason -- crash,
kill -9, power loss -- so there is no stale lock to clean up and no PID
check to get wrong. The pid written inside is informational only, for the
"already running" message; the lock itself is the flock.

The lock file is deliberately never deleted. If a finishing run removed it
while another run was opening it, the two could end up locking different
files (one on the deleted inode, one on a freshly created file) and both
proceed.
"""
from __future__ import annotations

import fcntl
import os
from pathlib import Path


class AlreadyRunning(Exception):
    """Something holds the lock. holder_pid: the process the kernel says
    holds it (/proc/locks), else the pid written in the file; None if
    neither can be read. holder_cmd: that process's command line, if it
    can be read. written_pid: the pid in the file, which whoever holds the
    lock wrote, so it's only a claim."""

    def __init__(self, path: Path, holder_pid: int | None, holder_cmd: str | None = None,
                 written_pid: int | None = None):
        super().__init__(f"{path} is locked by pid {holder_pid}")
        self.path = path
        self.holder_pid = holder_pid
        self.holder_cmd = holder_cmd
        self.written_pid = written_pid

    @property
    def looks_like_ensign(self) -> bool | None:
        """Whether the holder's command line names Ensign; None if unknown.
        Anything can name itself so: this only catches what doesn't try."""
        if self.holder_cmd is None:
            return None
        return "ensign" in self.holder_cmd.lower() or "main.py" in self.holder_cmd


class RunLock:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._fd: int | None = None

    def acquire(self) -> None:
        """Take the lock without waiting. Raises AlreadyRunning if it's held."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # O_NOFOLLOW: the lock is truncated and written below, so a symlink
        # planted here would aim that write at whatever it points to. As
        # root, config.py already refuses a data folder anyone else can
        # write to; this is a second line of defence. A symlink fails with
        # ELOOP (an OSError) instead of being followed.
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            writable = True
        except PermissionError:
            # e.g. the file was created by an earlier `sudo` run and is
            # root-owned. flock works on a read-only descriptor, so the
            # lock still holds; we just can't record our pid in it.
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            writable = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            written = self._read_pid(fd)
            actual = _kernel_holder(fd)
            os.close(fd)
            pid = actual if actual is not None else written
            raise AlreadyRunning(self.path, pid, _command_line(pid), written) from None
        except BaseException:
            os.close(fd)
            raise
        if writable:
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n".encode())
        self._fd = fd

    def release(self) -> None:
        """Drop the lock (closing the descriptor releases the flock)."""
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    @staticmethod
    def _read_pid(fd: int) -> int | None:
        try:
            return int(os.pread(fd, 32, 0).split()[0])
        except (OSError, ValueError, IndexError):
            return None


def _kernel_holder(fd: int) -> int | None:
    """The pid holding a flock on this open file, as the kernel lists it in
    /proc/locks (lines like "1: FLOCK  ADVISORY  WRITE 562 fe:00:1204279 0
    EOF": the pid, then the device as hex major:minor and the inode). The
    pid in the lock file is whatever the holder wrote; this is who holds it.
    None if it can't be told (no /proc, or the holder is in another pid
    namespace)."""
    try:
        st = os.fstat(fd)
        with open("/proc/locks", encoding="ascii", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    want = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    for line in lines:
        parts = line.split()
        # A waiting lock's line has "->" after the number; this one holds it.
        if len(parts) >= 6 and parts[1] == "FLOCK" and parts[5] == want:
            try:
                pid = int(parts[4])
            except ValueError:
                return None
            return pid if pid > 0 else None
    return None


def _command_line(pid: int | None) -> str | None:
    """A process's command line, its arguments joined by spaces, or None
    if it can't be read."""
    if pid is None:
        return None
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read(4096)
    except OSError:
        return None
    text = raw.rstrip(b"\0").replace(b"\0", b" ").decode("utf-8", "replace").strip()
    return text or None

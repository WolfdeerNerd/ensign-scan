"""Ensign's own SQLite files, and reading one without dropping SQLite's locks.

SQLite coordinates the processes using a database with POSIX advisory locks,
and close() cancels every such lock the process holds on that file, for all
its threads and descriptors (sqlite.org/howtocorrupt.html, section 2.2).
SQLite can't tell. So if Ensign opened its own database, or its -wal or -shm
file, to hash or scan it (a scan of the home folder reaches the data folder;
a hardlink to it can sit anywhere), the close() would silently drop the
locks of every connection the run has open. Another process opening the
database then takes itself for the only user and resets the -shm index
under the run, which crashes it with SIGBUS, or deletes -wal and -shm while
they're in use, which can corrupt the database.

So every place Ensign opens an SQLite file registers it here, and opens of
outside files go through fsutil.open_readable(): it opens the path with
O_PATH first (a descriptor that can't read; closing it leaves POSIX locks
alone) and checks the inode. One of Ensign's own files is copied by a helper
process (owncopy.py) into a nameless file (O_TMPFILE) beside it, and only
the copy comes back. Locks belong to a process, so the helper's close()
drops nothing of this one's, and the copy is a different inode."""

from __future__ import annotations

import errno
import os
import socket
import subprocess
import sys
from pathlib import Path

# The database itself, and the files SQLite keeps beside it.
_SIDES = ("", "-wal", "-shm", "-journal")
_HELPER = Path(__file__).with_name("owncopy.py")

_databases: set[str] = set()
# copy's (device, inode) -> (the original's path, the copy's stat when made)
_copies: dict[tuple[int, int], tuple[str, os.stat_result]] = {}


class CopyFailed(OSError):
    """One of Ensign's own files couldn't be copied for reading."""


def register(path: os.PathLike | str | None) -> None:
    """Note an SQLite database this process opens (by any route: an engine,
    sqlite3.connect, ATTACH). Never unregistered: once closed, a copy is
    merely unneeded, never wrong."""
    if path is None:
        return
    text = os.fspath(path)
    if text in ("", ":memory:") or text.startswith("file::memory:"):
        return
    _databases.add(os.path.abspath(text))


def owned(st: os.stat_result) -> str | None:
    """The path of the registered database file (or its -wal, -shm,
    -journal) that is this inode, or None. Compared by device and inode,
    stated fresh each time (side files come and go), so a hardlink or
    symlink under any name is caught. stat() opens nothing."""
    for database in tuple(_databases):
        for side in _SIDES:
            try:
                known = os.stat(database + side)
            except OSError:
                continue
            if (known.st_dev, known.st_ino) == (st.st_dev, st.st_ino):
                return database + side
    return None


def original_of(fd: int) -> str | None:
    """For a copy made here: the path it's a copy of. None otherwise."""
    found = _copy_of(fd)
    return found[0] if found else None


def as_copied(fd: int) -> os.stat_result | None:
    """For a copy made here: its own stat when it was made, to tell whether
    what was read from it changed. None otherwise."""
    found = _copy_of(fd)
    return found[1] if found else None


def _copy_of(fd: int) -> tuple[str, os.stat_result] | None:
    """The copy `fd` is, if it's one made here. Its inode number alone isn't
    enough: once a copy is closed, the filesystem can give that number to a
    new file. A copy has no name (no links), and nothing changes it after it
    is made, so its ctime (set by the kernel only) stays as it was."""
    try:
        st = os.fstat(fd)
    except OSError:
        return None
    key = (st.st_dev, st.st_ino)
    found = _copies.get(key)
    if found is None:
        return None
    if st.st_nlink != 0 or st.st_ctime_ns != found[1].st_ctime_ns:
        del _copies[key]   # that copy is gone; this is another file
        return None
    return found


def copy(handle: int, path: os.PathLike | str, st: os.stat_result, own: str) -> int:
    """A readable descriptor of a copy of the file `handle` (an O_PATH
    descriptor) refers to: one of Ensign's own SQLite files (`own`, its
    registered path). The copy is made by a helper process, in a nameless
    file in the same folder (deleted when its last descriptor closes, even
    after a crash). Raises CopyFailed with the reason, never returns less."""
    from . import longrun

    folder = os.path.dirname(own)
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with longrun.Watch(f"copying Ensign's own database file {os.fsdecode(os.fspath(path))} to scan it"):
            try:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", str(_HELPER), str(handle), str(child.fileno()),
                     str(st.st_dev), str(st.st_ino), folder],
                    pass_fds=(handle, child.fileno()), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            except OSError as exc:
                raise _failed(f"the helper couldn't be started ({exc.strerror or exc})") from None
            child.close()
            try:
                message, fds, _flags, _addr = socket.recv_fds(parent, 4096, 1)
            except OSError as exc:
                message, fds = f"no answer ({exc.strerror or exc})".encode(), []
            _out, err = proc.communicate()
    finally:
        parent.close()
        child.close()
    if proc.returncode != 0 or not fds or message != b"ok":
        for fd in fds:
            os.close(fd)
        said = message.decode("utf-8", "replace").removeprefix("error: ").strip()
        if not said:
            said = (err or b"").decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
            said = said[0] or f"the helper ended with code {proc.returncode}"
        raise _failed(said)
    fd = fds[0]
    copied = os.fstat(fd)
    _copies[(copied.st_dev, copied.st_ino)] = (os.path.realpath(os.fspath(path)), copied)
    return fd


def _failed(reason: str) -> CopyFailed:
    from .childproc import said
    return CopyFailed(errno.EIO, f"it's Ensign's own database, and it couldn't be copied to scan "
                                 f"it: {said(reason)}")

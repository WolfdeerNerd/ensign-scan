"""Filesystem helpers: safe stat, special-file detection, hashing.

Everything here is a small pure-ish function that takes a path and
returns a value or None. No database, no printing (logging only).
"""
from __future__ import annotations

import errno
import hashlib
import logging
import os
import re
import stat as statmod
from pathlib import Path

from rich.markup import escape

log = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024  # 1 MiB reads; 8 KiB was syscall-heavy on big files


def safe_lstat(path: Path) -> os.stat_result | None:
    """lstat that returns None instead of raising.

    Does NOT follow symlinks -- used for directory-mtime tracking
    (snapshot pruning), where following a symlinked directory would
    risk walking outside the intended tree or looping.
    """
    try:
        return os.lstat(path)
    except OSError as exc:
        log.error("stat failed for %s: %s", path, exc)
        return None


def stat_or_error(path: Path) -> tuple[os.stat_result | None, OSError | None]:
    """stat that returns the failure instead of raising, so the caller can
    tell "the file is gone / the symlink is broken" (FileNotFoundError)
    from a real refusal like PermissionError. Follows symlinks (unlike
    safe_lstat), so a symlink to a regular file is scanned through to its
    target: the target's content is what matters. stat() only reads
    metadata, so a symlink to a socket or FIFO can't hang here the way a
    read would. The caller decides what to log."""
    try:
        return os.stat(path), None
    except OSError as exc:
        return None, exc


def is_scannable(st: os.stat_result) -> bool:
    """True only for regular, non-empty files.

    Expects a stat_or_error() result (symlinks already resolved to their
    target) for file candidates. Sockets, pipes, and block/char devices
    hang forever on read; a symlink to one of those still resolves via
    stat() to the target's real type here, so it's correctly excluded
    too -- only the read of a socket/FIFO/device hangs, not the stat.
    One S_ISREG check replaces the four individual
    S_ISSOCK/S_ISFIFO/S_ISBLK/S_ISCHR checks.
    """
    return statmod.S_ISREG(st.st_mode) and st.st_size > 0


# Control characters: C0 (0x00-0x1F), DEL, and C1 (0x80-0x9F). Terminals act
# on these instead of displaying them -- ESC (0x1B) starts sequences that
# clear the screen, move the cursor, recolour or hide text, set the window
# title or plant a clickable link -- so a filename containing them could
# rewrite or disguise Ensign's own output, including its verdict on that
# very file ("terminal escape injection").
#
# Also the Unicode characters that reorder or break a line without showing
# anything ("Trojan Source"): the bidirectional controls (U+202E, RIGHT-TO-LEFT
# OVERRIDE, turns "invoice<U+202E>fdp.exe" into what reads as "invoiceexe.pdf"),
# the directional marks, and the line and paragraph separators, which some
# terminals and notification servers break the line at.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_NAMED_CONTROLS = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def printable(text: object) -> str:
    """Text from the filesystem made safe to show anywhere: every control
    character written out as a visible escape (\\n, \\t, \\x1b, ...), and
    bytes that aren't valid UTF-8 as \\xNN ("caf\\xe9.txt", not
    "caf\ufffd.txt"), so the file can still be found from the output.

    Used for the terminal (through shown()), the log file and desktop
    notifications. Ordinary names are returned unchanged.
    """
    text = str(text)
    try:
        text = text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    except UnicodeEncodeError:
        pass  # a stray surrogate that didn't come from a filename: leave it
    return _CONTROL_CHARS.sub(
        lambda m: _NAMED_CONTROLS.get(m.group(), f"\\x{ord(m.group()):02x}" if ord(m.group()) < 0x100
                                      else f"\\u{ord(m.group()):04x}"), text)


def shell_quote(word: str) -> str:
    """shlex.quote for a word in a hint you paste, that stays pasteable when
    the word holds something printable() would write out (a control
    character, a bidi control, a byte that isn't UTF-8). Such a word is
    written in bash's $'...' form, which zsh reads too: what's shown is
    plain text, and the shell turns the escapes back into the exact name."""
    import shlex
    if printable(word) == word:
        return shlex.quote(word)
    out = []
    for c in word:
        o = ord(c)
        if 0xDC80 <= o <= 0xDCFF:        # a byte that isn't UTF-8 (surrogateescape)
            out.append(f"\\x{o - 0xDC00:02x}")
        elif c in ("\\", "'"):
            out.append("\\" + c)
        elif c in _NAMED_CONTROLS:
            out.append(_NAMED_CONTROLS[c])
        elif _CONTROL_CHARS.match(c):    # a character: \u, so the shell writes its UTF-8
            out.append(f"\\x{o:02x}" if o < 0x80 else f"\\u{o:04x}")
        else:
            out.append(c)
    return "$'" + "".join(out) + "'"


def human_size(n: int) -> str:
    """Bytes as "68 B", "4.1 KiB", "2.0 GiB"."""
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def print_unwrapped(markup: str) -> None:
    """Print a line (Rich markup) without Rich breaking it at the window
    width. For lines holding a path: a path broken across lines is broken
    when copied, too (and --allow needs one you can paste). The terminal
    still wraps it on screen; it just stays one line."""
    from rich import get_console
    get_console().print(markup, soft_wrap=True)


def shown(text: object) -> str:
    """Make a string from the filesystem safe to print through rich.

    Paths and file names are chosen by whoever created the file, and rich
    reads "[...]" in printed text as markup: a directory named "a[" holding
    one named "b]" gives a path containing "[/b]", which makes rich raise
    and stop the report, and a file named "x[black on black]" hides the
    rest of its own line -- including the verdict. Newlines are shown as
    "\\n" so a name can't start a fake line of output, and every other
    control character is written out too (see printable()).
    """
    return escape(printable(text))


class NotScannable(OSError):
    """open_for_scan() opened something that isn't a regular, non-empty
    file -- the path changed between the walk's stat() and the open."""


# O_RDONLY  -- the descriptor clamd receives can only read, never write.
# O_CLOEXEC -- not inherited by anything Ensign runs (clamscan, pacman, ...).
# O_NONBLOCK -- stat() said "regular file", but if the path is swapped for a
#               FIFO before open(), a blocking open() would hang a worker
#               forever waiting for a writer. Non-blocking returns at once,
#               and the fstat() check below rejects it. (It has no effect
#               on reads from a regular file.)
# O_NOCTTY  -- a swapped-in terminal device can't become a controlling tty.
# Not O_NOFOLLOW: symlinks to files are followed on purpose (see scanner.py).
# The fstat() check applies to whatever the link resolved to.
_SCAN_OPEN_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY


def is_file_or_raise(path) -> bool:
    """Path.is_file() that tells "isn't there" from "couldn't check". From
    Python 3.14 is_file() is False for every error; this is False only for
    no such file (or a file where a folder should be), or for something
    that isn't a regular file, and raises OSError for anything else.
    Follows symlinks, as is_file() does."""
    try:
        return statmod.S_ISREG(os.stat(path).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def is_gone(path) -> bool:
    """Whether nothing is at path. Only "no such file" (or a file where a
    folder should be) counts: os.path.lexists() is also False for a path in
    a folder that can't be entered, which may still hold the file."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False
    return False


def is_dir_or_raise(path) -> bool:
    """Whether `path` is a folder (following a symlink): False only if
    nothing is there (or a part of the path isn't a folder). Any other error,
    a folder that can't be entered say, raises OSError. Path.is_dir() can't
    be relied on for that: from Python 3.14 it returns False for every
    error; up to 3.13 it raised for some."""
    try:
        return statmod.S_ISDIR(os.stat(path).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False


def open_readable(path, nofollow: bool = False) -> tuple[int, os.stat_result]:
    """Open `path` read-only without ever dropping Ensign's own SQLite locks.

    Returns (fd, the stat of the file at `path`). The caller owns the
    descriptor. Every open of a file Ensign doesn't own goes through here.

    close() cancels every POSIX lock this process holds on that file, and
    SQLite's are among them (see owndb.py): opening Ensign's own database,
    or its -wal or -shm file, by any name, and closing it, would leave the
    run's connections unguarded. So the path is opened with O_PATH first, a
    descriptor that can't read and whose close() leaves locks alone, and the
    inode is checked. One of Ensign's own files comes back as a copy made by
    a helper process (owndb.copy; CopyFailed, an OSError, says why if it
    can't be made), with the original's stat (its owner, mode and inode;
    if the database grew while being copied, the size recorded won't match
    next time, so it's scanned again). Anything else is reopened through
    /proc/self/fd, which opens the very inode checked, so nothing can be
    swapped in between.

    `nofollow`: a symlink at `path` raises OSError(ELOOP), as O_NOFOLLOW does."""
    from . import owndb

    handle = os.open(path, os.O_PATH | os.O_CLOEXEC | (os.O_NOFOLLOW if nofollow else 0))
    try:
        st = os.fstat(handle)
        if statmod.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), os.fspath(path))
        own = owndb.owned(st) if statmod.S_ISREG(st.st_mode) else None
        if own is not None:
            return owndb.copy(handle, path, st, own), st
        fd = os.open(f"/proc/self/fd/{handle}", _SCAN_OPEN_FLAGS)
    finally:
        os.close(handle)
    try:
        return fd, os.fstat(fd)
    except BaseException:
        os.close(fd)
        raise


def open_for_scan(path: Path) -> tuple[int, os.stat_result]:
    """Open `path` read-only for hashing and scanning, as the invoking user.

    Returns (fd, stat). The caller owns the descriptor and must close it.
    Raises OSError if it can't be opened (permission denied, vanished,
    Ensign's own database that couldn't be copied, ...), or NotScannable if
    what got opened isn't a regular, non-empty file. Opened through
    open_readable(), so one of Ensign's own SQLite files comes back as a
    copy, with the original's stat.

    Hashing and scanning through this one descriptor means the hash
    recorded and the verdict recorded are for the same file. With
    separate opens by path, the file could be replaced in between and the
    database would pair one file's hash with another file's verdict.
    """
    fd, st = open_readable(path)
    try:
        if not is_scannable(st):
            raise NotScannable(f"{path}: not a regular, non-empty file when opened")
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def changed_since_open(fd: int, st: os.stat_result) -> bool:
    """Whether the file open as `fd` changed (size, mtime, ctime) since it
    was opened and stated as `st` by open_for_scan() or open_readable().
    For a copy of Ensign's own database, compared with the copy's own stat
    when it was made: `st` is the original's, which keeps changing while
    the copy stays as it was read."""
    from . import owndb

    then = owndb.as_copied(fd) or st
    now = os.fstat(fd)
    return (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (then.st_size, then.st_mtime_ns, then.st_ctime_ns)


def sha256_fd(fd: int, watch=None) -> str:
    """SHA-256 hex digest of an open file, read from the start.

    Uses pread (an explicit offset), so it never moves the descriptor's
    shared position, and raises OSError on a read failure. `watch`, if
    given, is called with every chunk, in order (splitparts.PartFinder.feed):
    the file is read once for both.
    """
    hasher = hashlib.sha256()
    offset = 0
    while True:
        chunk = os.pread(fd, CHUNK_SIZE, offset)
        if not chunk:
            break
        hasher.update(chunk)
        if watch is not None:
            watch(chunk)
        offset += len(chunk)
    return hasher.hexdigest()


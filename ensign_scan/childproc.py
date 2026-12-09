"""Running one of Ensign's own sandboxed child processes: the YARA pass's
(yarachild.py) and the personal-information check's (personal.py).

Each child reads a hostile file and answers on stdout. Its answer is read
up to a limit (a child that writes more is broken or taken over, and
mustn't fill Ensign's memory), only the end of its stderr is kept, and
how it ended is described in words.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
from collections.abc import Callable, Iterable

from . import longrun


def run(argv: list[str], pass_fds: list[int], label: str, *, reply_limit: int, tail_limit: int = 4096,
        feed: Iterable[bytes] = (), started: Callable[[subprocess.Popen | None], None] | None = None,
        ) -> tuple[int, bytes, bytes]:
    """Run the child; returns (exit code, its stdout, the end of its stderr).

    stdout is kept up to reply_limit + 1 bytes, so a caller can tell an
    answer that was too long. `feed` is written to its stdin, then stdin is
    closed (with nothing to feed, it gets /dev/null). `started` is told the
    process, and None once it has ended (so it can be killed meanwhile).
    It runs in "/", with only `pass_fds` besides stdin, stdout and stderr."""
    chunks = list(feed)
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE if chunks else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            pass_fds=pass_fds, close_fds=True, cwd="/")
    if started is not None:
        started(proc)
    reply, tail = bytearray(), bytearray()

    def write_all() -> None:
        try:
            for data in chunks:
                proc.stdin.write(data)
            proc.stdin.close()
        except OSError:
            pass  # it died early; its exit says why

    def drain(stream, keep: bytearray, first: bool, limit: int) -> None:
        while chunk := stream.read(65536):
            if first:
                keep += chunk[:max(0, limit + 1 - len(keep))]
            else:
                keep += chunk
                del keep[:max(0, len(keep) - limit)]

    threads = [threading.Thread(target=drain, args=(proc.stdout, reply, True, reply_limit), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, tail, False, tail_limit), daemon=True)]
    if chunks:
        threads.append(threading.Thread(target=write_all, daemon=True))
    try:
        with longrun.Watch(label):
            for t in threads:
                t.start()
            code = proc.wait()
            for t in threads:
                t.join()
    except BaseException:
        # Interrupted (Ctrl+C) or failed while waiting: end the child first.
        # It's in a session of its own (sandbox.py), so Ctrl+C never reached
        # it, and left behind it would keep reading its file to the end.
        proc.kill()
        proc.wait()
        raise
    finally:
        if started is not None:
            started(None)
    return code, bytes(reply), bytes(tail)


def error_name(tail: bytes, prefix: str) -> str:
    """The name of the error a child said it failed with (its last stderr
    line, after `prefix`), or "an unknown error": only a name is taken,
    since a child taken over chooses what it writes."""
    line = last_line(tail).removeprefix(prefix)
    return line if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,80}", line) else "an unknown error"


def stopped_by(code: int | None) -> str | None:
    """The signal's name, if the child was killed by one ("SIGKILL")."""
    if code is None or code >= 0:
        return None
    try:
        return signal.Signals(-code).name
    except ValueError:
        return f"signal {-code}"


CHILD_TEXT = 300   # the most of a child's own words that's kept


def said(text: str, limit: int = CHILD_TEXT) -> str:
    """A child's own words (an error's message, a reason), made fit to keep
    and show as part of Ensign's: one line, runs of spaces and tabs made one
    space, every other control character written out (a newline as \\n, so
    it can't start a fake line), and cut at `limit` characters. A child
    taken over chooses them, and they're stored, listed and put in JSON."""
    from .fsutil import printable
    text = printable(re.sub(r"[ \t]+", " ", text).strip())
    return text if len(text) <= limit else text[:limit] + "…"


def last_line(tail: bytes) -> str:
    """The last line the child wrote to stderr (its reason, when it gives one)."""
    said = tail.decode("utf-8", "replace").strip().splitlines()
    return said[-1] if said else "no reason given"


def no_core_dumps() -> None:
    """Make this process leave no core dump if it crashes.

    A core dump is a copy of the process's memory, and a child's memory
    holds pieces of the files it reads, which may be private. PR_SET_DUMPABLE
    0 tells the kernel not to dump this process at all, whatever
    fs.suid_dumpable says, so systemd-coredump is never called and the
    desktop shows no crash alert. RLIMIT_CORE 0 covers systems that write
    core files directly. Ensign still sees the signal and records it. (The
    sandbox sets both again, and checks them; this covers the time before.)
    """
    import ctypes
    import resource
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4
    except (OSError, AttributeError):
        pass


def write_all(fd: int, data: bytes) -> None:
    """os.write until all of data is written (a pipe can take less at once)."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]

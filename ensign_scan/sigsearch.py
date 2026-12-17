"""Triage's signature search with yara-x, in a sandboxed process of its own.

`triage` and `report` show where a flagged file matches the signature
ClamAV named (sigmatch.py). With yara-x, each part of the signature is a
rule, compiled in Ensign's process from ClamAV's databases; the scan, the
part that reads the file, happens here, in a child process, one per file.
The file was flagged, may have been made to attack whatever reads it, and
under sudo Ensign runs as root. The child:

  * loads the compiled rules from its stdin (serialized by yara-x in
    Ensign's process, in memory only);
  * locks itself down before reading any of the file;
  * scans, and writes on stdout, for each part, how many matches it found,
    the first few, whether one is where ClamAV requires it, and how long
    it took; then exits.

Two ways, by how sigmatch searches the file:

  * held in memory (files up to 256 MiB, and report's samples): the bytes
    sigmatch already hashed are put in a memory file (memfd) and handed over
    read-only, so what's searched is exactly what was hashed. The child
    locks down like the personal-information check's (sandbox.lock_down_reader):
    no system call it may make names a file, so it needs no Landlock. It
    reads the memory file and scans the bytes (yara-x scans only bytes held
    in memory, or a file it opens by name);
  * searched where it is (larger files): the open file is handed over, and
    the child locks down like the sweep's YARA pass (sandbox.lock_down_here):
    Landlock, so it can read only that file, which it scans through
    /proc/self/fd/N. Without Landlock this way can't run, and the file
    isn't searched with yara-x. Under sudo, its file access is the file's
    owner's.

A file that gets shorter while yara-x reads it where it is ends the child
with SIGBUS (see yarachild.py); here that ends only the child, and is said.
The child has the YARA pass's memory allowance (yarachild.set_allowance),
and reaching it is said as such.

The child's answer is checked field by field: a child taken over writes it.
What it can't be stopped from is answering "not found"; the sandbox keeps
that the only harm it can do. No text of the child's is shown except
yara-x's error message, made printable (childproc.said).
"""
from __future__ import annotations

import io
import json
import math
import os
import platform
import signal
import sys
import time
from pathlib import Path
from typing import NamedTuple

from . import childproc, sandbox, yarachild, yaraengine

MEMORY, FILE = "memory", "file"
# The most of the child's answer read (a few numbers per part, at most
# `keep` matches each: far more than it needs), and of its stderr.
_REPLY_SIZE = 65536
_STDERR_TAIL = 4096
_CHILD_ERROR = 4   # an error after the lockdown; the child writes the error's name only
_HINT = "sudo journalctl -k -g type=1326 names the call"


class Failed(Exception):
    """The child didn't finish the search; the message says why."""


class Searched(NamedTuple):
    total: int                        # distinct matches found
    first: list[tuple[int, int]]      # the first `keep` (offset, length), sorted
    in_window: bool | None            # one inside the window asked about; None if none was
    took: float                       # seconds (the child's word: for the log only)


def why_not_possible(route: str) -> str | None:
    """Why the child can't run on this machine for `route`, or None."""
    if sandbox.machine() is None:
        return f"there's no list of allowed system calls for {platform.machine()} yet, so it can't be sandboxed"
    if route == FILE and sandbox.landlock_abi() < 1:
        return ("this kernel has no Landlock, which searching a file this large needs (without it, a "
                "file that took over yara-x could read and write any file its user can)")
    return None


def search(rules: dict[str, object], windows: dict[str, tuple[int, int] | None], *, keep: int,
           data: bytes | None = None, fd: int | None = None, size: int, memory: int | None,
           label: str = "signature search") -> dict[str, Searched | str]:
    """Each part's answer, by its id in `rules` (compiled yara-x rules): a
    Searched, or yara-x's error for that part (a string). Searches `data`
    (held in memory) or the open file `fd` (`size` bytes, as opened), in a
    child allowed `memory` bytes (yarachild.allowance; None if that couldn't
    be told, and then it doesn't run). There is no time limit. Raises Failed
    if the child didn't answer properly."""
    if memory is None:
        raise Failed(yarachild.NO_ALLOWANCE.removeprefix("not run: "))
    payload = {}
    for ident, compiled in rules.items():
        buf = io.BytesIO()
        compiled.serialize_into(buf)
        payload[ident] = buf.getvalue()
    if data is not None:
        handed, route, owner, size = _memory_file(data), MEMORY, None, len(data)
    else:
        st = os.fstat(fd)
        handed, route = fd, FILE
        # Under sudo, file access as the file's owner (sandbox.lock_down_here).
        owner = (st.st_uid, st.st_gid) if os.geteuid() == 0 else None
    header = {"route": route, "size": size, "keep": keep, "cap": yaraengine.MATCH_CAP, "memory": memory,
              "parts": [{"id": i, "length": len(payload[i]), "window": windows.get(i)} for i in payload]}
    try:
        code, reply, tail = childproc.run(_child_argv(handed, route, owner), [handed], label,
                                          reply_limit=_REPLY_SIZE, tail_limit=_STDERR_TAIL,
                                          feed=[json.dumps(header).encode() + b"\n", *payload.values()])
    finally:
        if route == MEMORY:
            os.close(handed)
    if yarachild.out_of_allowance(code, tail):
        raise Failed(f"it needed more than its memory allowance ({yarachild.memory_text(memory)}): the "
                     f"file matches the signature's parts too often to keep track of "
                     f"(yara_memory_percent sets the allowance)")
    if code == -signal.SIGSYS:
        raise Failed(f"the sandbox stopped it: it made a system call yara-x never needs. The file may "
                     f"have been made to attack it, or an update needs a new system call ({_HINT})")
    if code == -signal.SIGBUS:
        raise Failed("the file changed while it was searched (it got shorter, so the search was "
                     "stopped by SIGBUS)")
    if code == sandbox.FAILED:
        reason = childproc.last_line(tail).removeprefix("ensign sandbox: ")
        raise Failed(f"it couldn't be sandboxed, so it didn't search ({childproc.said(reason)})")
    if code == _CHILD_ERROR:
        name = childproc.error_name(tail, "ensign search: ")
        raise Failed(f"it failed with an error ({name}): a bug in Ensign or Python, not the sandbox "
                     f"stopping it")
    if code != 0:
        name = childproc.stopped_by(code)
        raise Failed(f"it was stopped by {name}" if name else f"it ended unexpectedly (exit code {code})")
    if not reply:
        raise Failed("it gave no answer")
    if len(reply) > _REPLY_SIZE:
        raise Failed("its answer was too long to be one")
    try:
        return _parse_answer(json.loads(reply), windows, set(payload), keep, size)
    except Exception as exc:
        # Anything at all: a child taken over chooses its answer, and one
        # nested deep enough makes the parser raise RecursionError.
        raise Failed(f"its answer wasn't a proper one ({type(exc).__name__})") from None


def _memory_file(data: bytes) -> int:
    """`data` in a memory file, opened read-only: the child can read it,
    not change it (as personal.check_bytes)."""
    fd = os.memfd_create("ensign-search", os.MFD_CLOEXEC)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        return os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(fd)


def _parse_answer(answer, windows: dict, idents: set[str], keep: int,
                  size: int) -> dict[str, Searched | str]:
    """The child's answer, checked: every part asked about, and only those;
    whole-number counts; at most `keep` matches, exactly min(total, keep),
    sorted and each once, each inside the file; a window answer exactly
    where a window was asked about. Anything off raises ValueError."""
    def whole(value, low: int, high: int) -> int:
        if type(value) is not int or not low <= value <= high:
            raise ValueError("not a whole number in range")
        return value
    if type(answer) is not dict or set(answer) != {"parts"} or type(answer["parts"]) is not dict:
        raise ValueError("not an answer")
    parts = answer["parts"]
    if set(parts) != idents:
        raise ValueError("not the parts asked about")
    out: dict[str, Searched | str] = {}
    for ident, got in parts.items():
        if type(got) is not dict:
            raise ValueError("not a part's answer")
        if set(got) == {"error"}:
            if type(got["error"]) is not str:
                raise ValueError("not an error")
            out[ident] = childproc.said(got["error"])
            continue
        if set(got) != {"total", "first", "in_window", "took"} or type(got["first"]) is not list:
            raise ValueError("not a part's answer")
        total = whole(got["total"], 0, 2**62)
        if len(got["first"]) != min(total, keep):
            raise ValueError("not the matches its count says")
        first = []
        for match in got["first"]:
            if type(match) is not list or len(match) != 2:
                raise ValueError("not a match")
            offset = whole(match[0], 0, max(size - 1, 0))
            first.append((offset, whole(match[1], 0, size - offset)))
        if first != sorted(set(first)):
            raise ValueError("matches not sorted, or repeated")
        if windows.get(ident) is None:
            if got["in_window"] is not None:
                raise ValueError("a window not asked about")
        elif type(got["in_window"]) is not bool:
            raise ValueError("no answer for its window")
        took = got["took"]
        if type(took) not in (int, float) or not math.isfinite(took) or not 0 <= took < 1e9:
            raise ValueError("not a time")
        out[ident] = Searched(total, first, got["in_window"], float(took))
    return out


def _child_argv(fd: int, route: str, owner: tuple[int, int] | None) -> list[str]:
    package_parent = str(Path(__file__).resolve().parent.parent)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None  # the folder Ensign was started from has been deleted
    path = [package_parent] + [p for p in sys.path if p and p != cwd]
    code = ("import sys; sys.path[:] = " + repr(path) + "; "
            "from ensign_scan import sigsearch; sigsearch.child_main(" + str(fd) + ", "
            + repr(route) + ", " + repr(owner) + ")")
    return [sys.executable, "-I", "-c", code]


def _read_exact(stream, n: int) -> bytes:
    data = stream.read(n)
    if data is None or len(data) != n:
        raise EOFError("rules cut short")
    return data


def child_main(fd: int, route: str, owner: tuple[int, int] | None) -> None:
    """Child side: load the rules from stdin, lock down, search `fd`, write
    the answer on stdout, exit. After the lockdown only os-level calls are
    used (Python's open() would ask ioctl whether a file is a terminal,
    and ioctl isn't allowed)."""
    childproc.no_core_dumps()
    import yara_x
    stdin = sys.stdin.buffer
    header = json.loads(stdin.readline())
    rules = [(p["id"], p["window"], yara_x.Rules.deserialize_from(io.BytesIO(_read_exact(stdin, p["length"]))))
             for p in header["parts"]]
    yarachild.set_allowance(header, "the signature search")
    if route == MEMORY:
        sandbox.lock_down_reader()            # ends this process if it can't be applied
    else:
        sandbox.lock_down_here([fd], owner)   # likewise
    # From here an uncaught error would print a traceback, which opens the
    # source file: a call the sandbox ends the process for. So every error
    # is caught and named instead (as yarachild.child_main).
    try:
        try:
            answer = json.dumps(_search_here(rules, fd, route, header)).encode()
        except MemoryError:
            os._exit(yarachild.OUT_OF_MEMORY)
        except BaseException as exc:
            childproc.write_all(2, f"ensign search: {type(exc).__name__}\n".encode())
            os._exit(_CHILD_ERROR)
        childproc.write_all(1, answer)
    except BaseException:
        os._exit(_CHILD_ERROR)
    os._exit(0)


def _search_here(rules: list, fd: int, route: str, header: dict) -> dict:
    """The child's search, already locked down: its answer."""
    import yara_x   # loaded before the lockdown (child_main): no file is opened now
    data = None
    if route == MEMORY:
        chunks, offset = [], 0
        while chunk := os.pread(fd, 8 * 2**20, offset):
            chunks.append(chunk)
            offset += len(chunk)
        data = b"".join(chunks)
        del chunks
    parts = {}
    for ident, window, compiled in rules:
        started = time.monotonic()
        scanner = yara_x.Scanner(compiled)   # no time limit: it takes what it takes
        scanner.max_matches_per_pattern(header["cap"])
        try:
            results = scanner.scan(data) if data is not None else scanner.scan_file(f"/proc/self/fd/{fd}")
        except yara_x.ScanError as exc:
            parts[ident] = {"error": f"{exc}"}
            continue
        found = sorted({(m.offset, m.length) for rule in results.matching_rules
                        for p in rule.patterns for m in p.matches})
        in_window = None
        if window is not None:
            lo, hi = window
            in_window = any(lo <= o <= hi for o, _ in found)
        parts[ident] = {"total": len(found), "first": [list(m) for m in found[:header["keep"]]],
                        "in_window": in_window, "took": time.monotonic() - started}
    return {"parts": parts}

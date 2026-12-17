"""The YARA pass, in a sandboxed process of its own, one per file.

yara-x reads a file by memory-mapping it: the kernel loads pages of the
file into memory as they are touched. If another program makes the file
shorter while YARA is reading it (Steam updating a game, say), the next
page touched no longer exists, and the kernel stops the whole process
with SIGBUS. Python can't catch that. In Ensign's own process it would end
the run on the spot, with no report. So the scanning happens in a child
process: a crash ends only the child, and Ensign records that the file
changed during the YARA pass. It also keeps Ensign responsive, since yara-x
holds Python's interpreter lock for as long as a scan runs.

The files are over 2 GiB, may be built by an attacker, and yara-x parses
them, so the child is sandboxed (docs/YARA_Sandbox_Design.md). Each file
gets a child of its own, which:

  * loads the rules from its stdin (serialized by yara-x in Ensign's
    process, in memory only; never written to disk);
  * locks itself down (sandbox.lock_down_here) before reading any of the
    file: it can then read only that file, which it gets as the open
    descriptor the sweep holds (so it's that very file, not whatever its
    path holds later), write nothing, run nothing, and make only the
    system calls on its list; it has no capabilities and no terminal;
  * scans /proc/self/fd/N, writes its answer as JSON on stdout, and exits.

One child per file because Landlock's rules are fixed once applied: a child
that may read only "this file" can scan only this file. Under sudo the
child's file access is the file owner's (it reopens the file through
/proc/self/fd/N, which the kernel checks against the file's permissions
as the child's filesystem identity), while the process itself stays
root's, with no capabilities, so the owner's processes can't signal it. Without
Landlock there's no YARA pass at all: seccomp alone can't keep the child
from reading and writing any file its user can.

The child runs the same Python with the same import path, minus the
current folder (so a planted module there can't load).
"""
from __future__ import annotations

import io
import json
import os
import platform
import re
import resource
import signal
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from . import childproc, memgroup, sandbox, yaraengine

# Distinct signatures reported per file, so a reply stays small; how many
# more matched is reported with them.
_MAX_HITS = 200
# The most of a child's answer read (JSON with at most _MAX_HITS names; far
# more than it needs), and of what it writes on stderr (the reason it
# failed, at the end): a child taken over by a file can't fill Ensign's
# memory by writing without end. Anything past these is read and dropped.
_REPLY_SIZE = 65536
_STDERR_TAIL = 4096
_CHILD_ERROR = 4   # an error after the lockdown; the child writes the error's name only
OUT_OF_MEMORY = 5   # the scan needed more than the child's memory allowance
# The memory allowance's default, as a percent of total RAM (the config's
# yara_memory_percent).
DEFAULT_MEMORY_PERCENT = 25
# Children the sandbox stops in a row before the rest of the sweep's YARA
# passes aren't run: two, as for clamscan's batches.
_STOPPED_LIMIT = 2


def allowance(percent: int) -> int | None:
    """`percent` of the memory this run may use, in bytes: the machine's
    total RAM, or the limit on Ensign's control group if that's lower
    (memgroup.py). The memory allowance of a yara-x process (config
    yara_memory_percent). None if the total can't be told: then no yara-x
    process runs, never one without a limit. A group limit that can't be
    read leaves RAM; a scan's plan says so (scanner._memory_limit_note)."""
    try:
        total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        return None
    group = memgroup.group_limit()
    if group.size is not None:
        total = min(total, group.size)
    return total * percent // 100 if total > 0 else None


def memory_text(size: int) -> str:
    """An allowance as said on screen: 256 MiB, 3.9 GiB."""
    return f"{size / 2**30:.1f} GiB" if size >= 2**30 else f"{size // 2**20} MiB"


NO_ALLOWANCE = ("not run: how much memory this machine has couldn't be told, so yara-x would have no "
                "memory allowance")


def set_allowance(header: dict, stage: str) -> None:
    """Child side, before the lockdown: apply the memory allowance from its
    header (RLIMIT_DATA, the kernel's limit on the private memory a process
    may allocate: the matches yara-x keeps count, the file it maps read-only
    doesn't). A child given none, or one it can't apply, doesn't scan: it
    ends as the sandbox failing, with why. `stage` names what wasn't run."""
    memory = header.get("memory")
    if type(memory) is not int or memory <= 0:
        _refuse(f"no memory allowance was given; {stage} was not run")
    try:
        resource.setrlimit(resource.RLIMIT_DATA, (memory, memory))
    except (ValueError, OSError) as exc:
        _refuse(f"its memory allowance couldn't be set ({type(exc).__name__}); {stage} was not run")


# What Rust writes before it aborts on an allocation it can't make (yara-x
# allocates most of its memory that way): "memory allocation of 25165824
# bytes failed". The abort then raises SIGABRT, a call the sandbox doesn't
# allow, so the process ends by SIGSYS: this line is what tells it apart.
_ALLOCATION_FAILED = re.compile(rb"memory allocation of [0-9]+ bytes failed")


def out_of_allowance(code: int | None, tail: bytes) -> bool:
    """Whether a child ended by reaching its memory allowance: Python's
    MemoryError (OUT_OF_MEMORY), or Rust's abort on a failed allocation
    (SIGSYS or SIGABRT, with its line on stderr). A child taken over could
    write that line itself; all it gains is this reason instead of the
    sandbox's: the file is not fully scanned either way."""
    if code == OUT_OF_MEMORY:
        return True
    return code in (-signal.SIGSYS, -signal.SIGABRT) and any(
        _ALLOCATION_FAILED.fullmatch(line.strip()) for line in tail.splitlines())


def _refuse(why: str) -> None:
    childproc.write_all(2, f"ensign sandbox: {why}\n".encode())
    os._exit(sandbox.FAILED)


def why_not_possible() -> str | None:
    """Why the YARA pass can't run sandboxed on this machine, or None."""
    if sandbox.landlock_abi() < 1:
        return ("not run: this kernel has no Landlock, which the YARA pass needs (without it, a "
                "file that took over yara-x could read and write any file its user can)")
    if sandbox.machine() is None:
        return f"not run: the YARA pass has no list of allowed system calls for {platform.machine()} yet"
    return None


def first_in_place(offsets: list[int], place, size: int) -> int | None:
    """The first match that counts for a signature: the first offset
    inside its `place` (bigrules.place), in a file of `size` bytes. None
    when the place can't be told (none, malformed, or tied to the
    executable's layout) or no offset is inside it: no offset is given
    rather than one where the signature doesn't look."""
    if place == "anywhere":
        return min(offsets) if offsets else None
    m = re.fullmatch(r"(start|end):(\d+):(\d+)", place) if type(place) is str else None
    if m is None:
        return None
    lo = int(m[2]) if m[1] == "start" else size - int(m[2])
    inside = [o for o in offsets if lo <= o <= lo + int(m[3])]
    return min(inside) if inside else None


def undecided_note(names: list[str], more: int = 0) -> str:
    """How a file's record says which signatures the YARA pass couldn't
    decide (Worker.undecided): never "nothing found" for those."""
    total = len(names) + more
    shown_names = ", ".join(names[:5]) + (f" and {total - 5} more" if total > 5 else "")
    return (f"YARA couldn't decide {total} signature{'' if total == 1 else 's'} ({shown_names}): "
            f"{'its pattern appears' if total == 1 else 'their patterns appear'} at least "
            f"{yaraengine.MATCH_CAP:,} times in the file, the most yara-x keeps, so a match where "
            f"{'it is' if total == 1 else 'they are'} tied to can't be seen")


class ChildFailed(Exception):
    """The child process ended or stopped answering mid-file."""


class NotRun(ChildFailed):
    """No child was started for this file: the YARA pass can't run (no
    Landlock, no system-call list), or the sandbox stopped the last ones."""


class Answer(NamedTuple):
    hits: list[tuple[str, int | None]]   # (signature, offset of its first match)
    more: int                            # signatures past _MAX_HITS, not named
    undecided: list[str]                 # signatures yara-x's match cap kept from being decided
    undecided_more: int                  # undecided past _MAX_HITS, not named
    error: str | None                    # yara-x's error, if it raised


def _parse_answer(answer, allowed: frozenset[str], size: int) -> Answer:
    """The YARA child's answer, checked. A child taken over writes it, so
    each hit must name a signature from the rules it was handed, at an
    offset inside the file, each once, with no more than _MAX_HITS; the
    same for the undecided ones, which must also not be hits; anything off
    raises ValueError."""
    def count(value, top: int) -> int:
        if type(value) is not int or not 0 <= value < top:
            raise ValueError("not a count")
        return value
    if type(answer) is not dict:
        raise ValueError("not an answer")
    if set(answer) == {"error"}:
        if type(answer["error"]) is not str:
            raise ValueError("not an error")
        return Answer([], 0, [], 0, childproc.said(answer["error"]))   # yara-x's message, for debugging
    if set(answer) != {"hits", "more", "undecided", "undecided_more"} \
            or type(answer["hits"]) is not list or type(answer["undecided"]) is not list:
        raise ValueError("not an answer")
    if len(answer["hits"]) > _MAX_HITS or len(answer["undecided"]) > _MAX_HITS:
        raise ValueError("too many hits")
    hits, seen = [], set()
    for hit in answer["hits"]:
        if type(hit) is not list or len(hit) != 2:
            raise ValueError("not a hit")
        name, offset = hit
        if type(name) is not str or name not in allowed or name in seen:
            raise ValueError("not a signature it was given")
        seen.add(name)
        hits.append((name, None if offset is None else count(offset, max(size, 1))))
    undecided = []
    for name in answer["undecided"]:
        if type(name) is not str or name not in allowed or name in seen:
            raise ValueError("not a signature it was given")
        seen.add(name)
        undecided.append(name)
    return Answer(hits, count(answer["more"], 2**62), undecided, count(answer["undecided_more"], 2**62), None)


def _describe_exit(code: int | None) -> str:
    if code == -signal.SIGBUS:
        return ("the file changed while YARA was reading it (it got shorter, so the YARA "
                "process was stopped by SIGBUS)")
    name = childproc.stopped_by(code)
    if name is not None:
        return f"the YARA process was stopped by {name}"
    return f"the YARA process ended unexpectedly (exit code {code})"


class Worker:
    """Parent side: one sandboxed child per file (see the module's docstring)."""

    def __init__(self, compiled: dict, names: dict, memory: int | None = None) -> None:
        # bucket -> the signature names its rules report (bigrules.Loaded.names):
        # a hit naming anything else is the child lying, never taken.
        self._names = dict(names)
        # Each child's memory allowance, in bytes (allowance()); None if it
        # can't be told, and then no child runs.
        self._memory = memory if memory is not None else allowance(DEFAULT_MEMORY_PERCENT)
        # bucket -> serialized rules (yara-x Rules.serialize_into)
        self._payload = {}
        for bucket, rules in compiled.items():
            buf = io.BytesIO()
            rules.serialize_into(buf)
            self._payload[bucket] = buf.getvalue()
        # Set by scan() for the file it was last given, and reset first, so
        # a file whose pass failed never carries the one before's:
        self.more = 0             # how many more signatures matched than it names
        self.undecided: list[str] = []   # signatures the match cap kept from being decided
        self.undecided_more = 0          # how many more of those than it names
        self._proc: subprocess.Popen | None = None   # the child scanning now
        self._started = 0                             # children started
        self._stopped = 0                             # stopped by the sandbox, in a row

    def _child_argv(self, fd: int, owner: tuple[int, int] | None) -> list[str]:
        package_parent = str(Path(__file__).resolve().parent.parent)
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = None  # the folder Ensign was started from has been deleted
        path = [package_parent] + [p for p in sys.path if p and p != cwd]
        code = ("import sys; sys.path[:] = " + repr(path) + "; "
                "from ensign_scan import yarachild; yarachild.child_main(" + str(fd) + ", " + repr(owner) + ")")
        return [sys.executable, "-I", "-c", code]

    def scan(self, fd: int, buckets: list[str], label: str = "a file") -> list[tuple[str, int | None]]:
        """(signature name, offset) hits for the open file `fd`. There is no
        time limit: a long pass is logged as `label` (longrun.Watch), never
        stopped. Raises NotRun if no child could be started for it, and
        ChildFailed if the child didn't answer. The signatures it couldn't
        decide are left in .undecided (and .undecided_more)."""
        self.more, self.undecided, self.undecided_more = 0, [], 0
        why = why_not_possible()
        if why:
            raise NotRun(why)
        if self._memory is None:
            raise NotRun(NO_ALLOWANCE)
        if self._stopped >= _STOPPED_LIMIT:
            raise NotRun("not run: the sandbox stopped the YARA process on the last "
                         f"{_STOPPED_LIMIT} files: most likely an update to Python or yara-x needs a "
                         "system call its list doesn't have (sudo journalctl -k -g type=1326 names it)")
        try:
            return self._scan(fd, buckets, label)
        except ChildFailed:
            raise
        except Exception as exc:
            # Whatever went wrong talking to the child, it ends this file's
            # YARA pass, never the run.
            self.close(kill=True)
            raise ChildFailed(f"the YARA process couldn't be used ({type(exc).__name__}: {exc})") from None

    def _scan(self, fd: int, buckets: list[str], label: str) -> list[tuple[str, int | None]]:
        # Under sudo, file access as the file's owner: it reopens the file
        # through /proc/self/fd/N, which is checked against the owner's
        # permissions (lock_down_here: the process itself stays root's, with
        # no capabilities, out of the owner's reach).
        st = os.fstat(fd)
        owner = (st.st_uid, st.st_gid) if os.geteuid() == 0 else None
        wanted = {b: self._payload[b] for b in buckets}
        rules = json.dumps({"buckets": {b: len(data) for b, data in wanted.items()},
                            "memory": self._memory}).encode() + b"\n"
        feed = [rules, *wanted.values()]

        def started(proc) -> None:
            self._proc = proc
            if proc is not None:
                self._started += 1

        code, reply, tail = childproc.run(self._child_argv(fd, owner), [fd], f"YARA pass of {label}",
                                          reply_limit=_REPLY_SIZE, tail_limit=_STDERR_TAIL,
                                          feed=feed, started=started)
        if out_of_allowance(code, tail):
            # The file, not yara-x needing a new system call: not counted
            # toward stopping the run's YARA passes.
            self._stopped = 0
            raise ChildFailed(f"the YARA pass needed more than its memory allowance "
                              f"({memory_text(self._memory)}): the file matches some signatures' patterns "
                              f"too often to keep track of (yara_memory_percent sets the allowance)")
        if code == -signal.SIGSYS:
            self._stopped += 1
            raise ChildFailed("the sandbox stopped the YARA process: it made a system call yara-x never "
                              "needs. The file may have been made to attack it, or an update needs a new "
                              "system call (sudo journalctl -k -g type=1326 names it)")
        self._stopped = 0
        if code == sandbox.FAILED:
            reason = childproc.last_line(tail).removeprefix("ensign sandbox: ").removesuffix("; the YARA pass was not run")
            raise ChildFailed(f"the YARA process couldn't be sandboxed, so it didn't scan: {childproc.said(reason)}")
        if code == _CHILD_ERROR:
            name = childproc.error_name(tail, "ensign yara: ")
            raise ChildFailed(f"the YARA process failed with an error ({name}): a bug in Ensign or "
                              f"Python, not the sandbox stopping it")
        if code != 0 or not reply:
            raise ChildFailed(_describe_exit(code))
        if len(reply) > _REPLY_SIZE:
            raise ChildFailed("the YARA process's answer was too long to be one")
        allowed = frozenset().union(*(self._names.get(b, frozenset()) for b in buckets))
        try:
            got = _parse_answer(json.loads(reply), allowed, st.st_size)
        except Exception as exc:
            # Anything at all: a child taken over chooses its answer, and one
            # nested deep enough makes the parser raise RecursionError.
            raise ChildFailed(f"the YARA process's answer wasn't a proper one ({type(exc).__name__})") from None
        if got.error is not None:
            raise ChildFailed(got.error)
        self.more, self.undecided, self.undecided_more = got.more, got.undecided, got.undecided_more
        return got.hits

    def close(self, kill: bool = False) -> None:
        """Ends the child scanning now, if `kill` (the sweep is over, or
        failed); otherwise there's nothing to close between files."""
        proc = self._proc
        if proc is not None and kill and proc.poll() is None:
            proc.kill()


def _read_exact(stream, n: int) -> bytes:
    data = stream.read(n)
    if data is None or len(data) != n:
        raise EOFError("rules cut short")
    return data


_no_core_dumps = childproc.no_core_dumps


def child_main(fd: int, owner: tuple[int, int] | None) -> None:
    """Child side: load the rules from stdin, lock down, scan the open file
    `fd`, write the answer on stdout, exit. After the lockdown only
    os-level calls are used (Python's open() would ask ioctl whether a file
    is a terminal, and ioctl isn't allowed)."""
    _no_core_dumps()
    import yara_x
    stdin = sys.stdin.buffer
    header = json.loads(stdin.readline())
    rules = {b: yara_x.Rules.deserialize_from(io.BytesIO(_read_exact(stdin, n)))
             for b, n in header["buckets"].items()}
    set_allowance(header, "the YARA pass")
    sandbox.lock_down_here([fd], owner)   # ends this process if it can't be applied
    # From here, an uncaught error would make Python print a traceback, and
    # printing one opens the source file: a call the sandbox ends the
    # process for, so a plain bug would look like the sandbox stopping a
    # hostile file (and count toward ending the run's YARA pass). Every
    # error is caught and named instead, as in personal._child_main().
    try:
        try:
            answer = json.dumps(_scan_here(rules, fd)).encode()
        except MemoryError:
            os._exit(OUT_OF_MEMORY)
        except BaseException as exc:
            childproc.write_all(2, f"ensign yara: {type(exc).__name__}\n".encode())
            os._exit(_CHILD_ERROR)
        childproc.write_all(1, answer)
    except BaseException:
        os._exit(_CHILD_ERROR)
    os._exit(0)


def _scan_here(rules: dict, fd: int) -> dict:
    """The child's scan of `fd`, already locked down: its answer, or
    {"error": ...} when yara-x raises (its message, for debugging)."""
    import yara_x   # loaded before the lockdown (child_main): no file is opened now
    try:
        hits, capped = [], set()
        size = os.fstat(fd).st_size
        for ruleset in rules.values():
            scanner = yara_x.Scanner(ruleset)   # no time limit: it takes what it takes
            # The cap the companion rules are written against (bigrules), set
            # here so a new yara-x default can't move it from under them.
            scanner.max_matches_per_pattern(yaraengine.MATCH_CAP)
            results = scanner.scan_file(f"/proc/self/fd/{fd}")
            for rule in results.matching_rules:
                meta = dict(rule.metadata)
                name = meta.get("clamav_name", rule.identifier)
                if meta.get("undecided") is True:   # a companion: the pattern reached the cap
                    capped.add(name)
                    continue
                offsets = [m.offset for p in rule.patterns for m in p.matches]
                hits.append([name, first_in_place(offsets, meta.get("place"), size)])
        first: dict[str, int | None] = {}   # each signature once, at its first match
        for name, offset in hits:
            if name not in first or (offset is not None
                                     and (first[name] is None or offset < first[name])):
                first[name] = offset
        ordered = sorted(first.items(), key=lambda h: (h[1] is None, h[1] or 0, h[0]))
        # Undecided only where the rule itself didn't match: a match found
        # within the range before the cap decides it.
        undecided = sorted(capped - set(first))
        reply = {"hits": [list(h) for h in ordered[:_MAX_HITS]],
                 "more": max(0, len(ordered) - _MAX_HITS),
                 "undecided": undecided[:_MAX_HITS],
                 "undecided_more": max(0, len(undecided) - _MAX_HITS)}
    except MemoryError:
        raise   # past the allowance: said as such (child_main), not as yara-x's error
    except Exception as exc:
        reply = {"error": f"{type(exc).__name__}: {exc}"}
    return reply

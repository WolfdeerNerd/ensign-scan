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
child runs as the file's owner (it reopens the file through
/proc/self/fd/N, which the kernel checks against the file's permissions
as the child's user), with no capabilities; root's own files are scanned as root, with none. Without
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
import signal
import subprocess
import sys
import threading
from pathlib import Path

from . import longrun, sandbox

# Distinct signatures reported per file, so a reply stays small; how many
# more matched is reported with them.
_MAX_HITS = 200
# The most of a child's answer read (JSON with at most _MAX_HITS names; far
# more than it needs), and of what it writes on stderr (the reason it
# failed, at the end): a child taken over by a file can't fill Ensign's
# memory by writing without end. Anything past these is read and dropped.
_REPLY_SIZE = 65536
_STDERR_TAIL = 4096
# Children the sandbox stops in a row before the rest of the sweep's YARA
# passes aren't run: two, as for clamscan's batches.
_STOPPED_LIMIT = 2


def why_not_possible() -> str | None:
    """Why the YARA pass can't run sandboxed on this machine, or None."""
    if sandbox.landlock_abi() < 1:
        return ("not run: this kernel has no Landlock, which the YARA pass needs (without it, a "
                "file that took over yara-x could read and write any file its user can)")
    if sandbox.machine() is None:
        return f"not run: the YARA pass has no list of allowed system calls for {platform.machine()} yet"
    return None


class ChildFailed(Exception):
    """The child process ended or stopped answering mid-file."""


class NotRun(ChildFailed):
    """No child was started for this file: the YARA pass can't run (no
    Landlock, no system-call list), or the sandbox stopped the last ones."""


def _describe_exit(code: int | None) -> str:
    if code is not None and code < 0:
        sig = -code
        if sig == signal.SIGBUS:
            return ("the file changed while YARA was reading it (it got shorter, so the YARA "
                    "process was stopped by SIGBUS)")
        try:
            name = signal.Signals(sig).name
        except ValueError:
            name = f"signal {sig}"
        return f"the YARA process was stopped by {name}"
    return f"the YARA process ended unexpectedly (exit code {code})"


class Worker:
    """Parent side: one sandboxed child per file (see the module's docstring)."""

    def __init__(self, compiled: dict) -> None:
        # bucket -> serialized rules (yara-x Rules.serialize_into)
        self._payload = {}
        for bucket, rules in compiled.items():
            buf = io.BytesIO()
            rules.serialize_into(buf)
            self._payload[bucket] = buf.getvalue()
        self.more = 0   # set by scan(): how many more signatures matched than it names
        self._proc: subprocess.Popen | None = None   # the child scanning now
        self._started = 0                             # children started
        self._stopped = 0                             # stopped by the sandbox, in a row

    def _child_argv(self, fd: int, user: tuple[int, int] | None) -> list[str]:
        package_parent = str(Path(__file__).resolve().parent.parent)
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = None  # the folder Ensign was started from has been deleted
        path = [package_parent] + [p for p in sys.path if p and p != cwd]
        code = ("import sys; sys.path[:] = " + repr(path) + "; "
                "from ensign_scan import yarachild; yarachild.child_main(" + str(fd) + ", " + repr(user) + ")")
        return [sys.executable, "-I", "-c", code]

    def scan(self, fd: int, buckets: list[str], label: str = "a file") -> list[tuple[str, int | None]]:
        """(signature name, offset) hits for the open file `fd`. There is no
        time limit: a long pass is logged as `label` (longrun.Watch), never
        stopped. Raises NotRun if no child could be started for it, and
        ChildFailed if the child didn't answer."""
        why = why_not_possible()
        if why:
            raise NotRun(why)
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
        # Under sudo, as the file's owner: it reopens the file through
        # /proc/self/fd/N, which is checked as the child's user. Root's own file stays root's
        # (with no capabilities; lock_down_here drops them).
        st = os.fstat(fd)
        user = (st.st_uid, st.st_gid) if os.geteuid() == 0 else None
        wanted = {b: self._payload[b] for b in buckets}
        rules = json.dumps({"buckets": {b: len(data) for b, data in wanted.items()}}).encode() + b"\n"
        proc = subprocess.Popen(
            self._child_argv(fd, user), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, pass_fds=[fd], close_fds=True, cwd="/")
        self._proc = proc
        self._started += 1
        reply, tail = bytearray(), bytearray()

        def feed() -> None:
            try:
                proc.stdin.write(rules)
                for data in wanted.values():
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

        threads = [threading.Thread(target=feed, daemon=True),
                   threading.Thread(target=drain, args=(proc.stdout, reply, True, _REPLY_SIZE), daemon=True),
                   threading.Thread(target=drain, args=(proc.stderr, tail, False, _STDERR_TAIL), daemon=True)]
        try:
            with longrun.Watch(f"YARA pass of {label}"):
                for t in threads:
                    t.start()
                code = proc.wait()
                for t in threads:
                    t.join()
        finally:
            self._proc = None
        if code == -signal.SIGSYS:
            self._stopped += 1
            raise ChildFailed("the sandbox stopped the YARA process: it made a system call yara-x never "
                              "needs. The file may have been made to attack it, or an update needs a new "
                              "system call (sudo journalctl -k -g type=1326 names it)")
        self._stopped = 0
        if code == sandbox.FAILED:
            said = tail.decode("utf-8", "replace").strip().splitlines()
            reason = said[-1] if said else "no reason given"
            reason = reason.removeprefix("ensign sandbox: ").removesuffix("; the YARA pass was not run")
            raise ChildFailed(f"the YARA process couldn't be sandboxed, so it didn't scan: {reason}")
        if code != 0 or not reply:
            raise ChildFailed(_describe_exit(code))
        if len(reply) > _REPLY_SIZE:
            raise ChildFailed("the YARA process's answer was too long to be one")
        answer = json.loads(bytes(reply))
        if "error" in answer:
            raise ChildFailed(answer["error"])
        self.more = int(answer.get("more", 0))   # signatures past _MAX_HITS, not named
        return [(str(name), None if offset is None else int(offset)) for name, offset in answer["hits"]]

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


def _no_core_dumps() -> None:
    """Make this process leave no core dump if it crashes.

    A core dump is a copy of the process's memory, and this process's
    memory holds pieces of the files it scans, which may be private. A
    crash here is also expected (the SIGBUS above), and handled. So:
    PR_SET_DUMPABLE 0 tells the kernel not to dump this process at all,
    whatever fs.suid_dumpable says, so systemd-coredump is never called and
    the desktop shows no crash alert. RLIMIT_CORE 0 covers systems that
    write core files directly. Ensign still sees the signal and records it.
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


def child_main(fd: int, user: tuple[int, int] | None) -> None:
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
    sandbox.lock_down_here([fd], user)   # ends this process if it can't be applied
    try:
        hits = []
        for ruleset in rules.values():
            scanner = yara_x.Scanner(ruleset)   # no time limit: it takes what it takes
            results = scanner.scan_file(f"/proc/self/fd/{fd}")
            for rule in results.matching_rules:
                offsets = [m.offset for p in rule.patterns for m in p.matches]
                name = dict(rule.metadata).get("clamav_name", rule.identifier)
                hits.append([name, min(offsets) if offsets else None])
        first: dict[str, int | None] = {}   # each signature once, at its first match
        for name, offset in hits:
            if name not in first or (offset is not None
                                     and (first[name] is None or offset < first[name])):
                first[name] = offset
        ordered = sorted(first.items(), key=lambda h: (h[1] is None, h[1] or 0, h[0]))
        reply = {"hits": [list(h) for h in ordered[:_MAX_HITS]],
                 "more": max(0, len(ordered) - _MAX_HITS)}
    except Exception as exc:
        reply = {"error": f"{type(exc).__name__}: {exc}"}
    data = memoryview(json.dumps(reply).encode())
    while data:
        data = data[os.write(1, data):]
    os._exit(0)

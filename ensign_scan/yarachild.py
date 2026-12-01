"""The YARA pass, in its own process.

yara-x reads a file by memory-mapping it: the kernel loads pages of the
file into memory as they are touched. If another program makes the file
shorter while YARA is reading it (Steam updating a game, say), the next
page touched no longer exists, and the kernel stops the whole process
with SIGBUS. Python can't catch that. In Ensign's own process it would end
the run on the spot, with no report.

So the scanning happens here, in a child process that lives for one
sweep. A SIGBUS (or any other crash) ends only the child: Ensign records
that the file changed during the YARA pass, and starts a new child for the
next file. It also keeps Ensign responsive, since yara-x holds Python's
interpreter lock for as long as a scan runs.

How they talk:
  * the compiled rules go in once, on the child's stdin (serialized by
    yara-x, in memory only; never written to disk);
  * each file goes over a Unix socket as its open descriptor (SCM_RIGHTS),
    the one the sweep already holds, with a short JSON request; the child
    scans /proc/self/fd/N, which is that very file, and answers in JSON.
    Messages on a SOCK_SEQPACKET socket arrive whole, one per request.

The child runs as the same user as Ensign, with the same Python and the
same import path, minus the current folder (so a planted module there
can't load).
"""
from __future__ import annotations

import io
import json
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

from . import longrun

# Distinct signatures reported per file, so a reply always fits in one
# message (_REPLY_SIZE); how many more matched is reported with them.
_MAX_HITS = 200
_REPLY_SIZE = 65536


class ChildFailed(Exception):
    """The child process ended or stopped answering mid-file."""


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
    """Parent side: starts the child on first use, and again after a crash."""

    def __init__(self, compiled: dict) -> None:
        # bucket -> serialized rules (yara-x Rules.serialize_into)
        self._payload = {}
        for bucket, rules in compiled.items():
            buf = io.BytesIO()
            rules.serialize_into(buf)
            self._payload[bucket] = buf.getvalue()
        self.more = 0   # set by scan(): how many more signatures matched than it names
        self._proc: subprocess.Popen | None = None
        self._sock: socket.socket | None = None

    def _start(self) -> None:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        package_parent = str(Path(__file__).resolve().parent.parent)
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = None  # the folder Ensign was started from has been deleted
        path = [package_parent] + [p for p in sys.path if p and p != cwd]
        code = ("import sys; sys.path[:] = " + repr(path) + "; "
                "from ensign_scan import yarachild; yarachild.child_main(" + str(child.fileno()) + ")")
        self._proc = subprocess.Popen(
            [sys.executable, "-I", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, pass_fds=[child.fileno()], close_fds=True, cwd="/")
        child.close()
        self._sock = parent
        header = json.dumps({"buckets": {b: len(data) for b, data in self._payload.items()}}
                            ).encode() + b"\n"
        try:
            self._proc.stdin.write(header)
            for data in self._payload.values():
                self._proc.stdin.write(data)
            self._proc.stdin.close()
        except OSError:
            pass  # it died at once; the first request reports why

    def scan(self, fd: int, buckets: list[str], label: str = "a file") -> list[tuple[str, int | None]]:
        """(signature name, offset) hits for the open file `fd`. There is no
        time limit: a long pass is logged as `label` (longrun.Watch), never
        stopped. Raises ChildFailed if the child crashed."""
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
        if self._proc is None or self._proc.poll() is not None:
            self.close()
            self._start()
        request = json.dumps({"buckets": buckets}).encode()
        try:
            # Waits as long as the pass takes; a crashed child closes its end,
            # so the wait ends with an empty reply.
            with longrun.Watch(f"YARA pass of {label}"):
                socket.send_fds(self._sock, [request], [fd])
                reply = self._sock.recv(_REPLY_SIZE)
        except OSError:
            reply = b""
        if not reply:
            code = self._proc.wait(timeout=30) if self._proc else None
            self.close()
            raise ChildFailed(_describe_exit(code))
        answer = json.loads(reply)
        if "error" in answer:
            raise ChildFailed(answer["error"])
        self.more = int(answer.get("more", 0))   # signatures past _MAX_HITS, not named
        return [(name, offset) for name, offset in answer["hits"]]

    def close(self, kill: bool = False) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self._proc is not None:
            if kill and self._proc.poll() is None:
                self._proc.kill()
            try:
                self._proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
            self._proc = None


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


def child_main(sock_fd: int) -> None:
    """Child side: load the rules from stdin, then answer one request per
    file until the parent closes the socket."""
    _no_core_dumps()
    import yara_x
    stdin = sys.stdin.buffer
    header = json.loads(stdin.readline())
    rules = {b: yara_x.Rules.deserialize_from(io.BytesIO(_read_exact(stdin, n)))
             for b, n in header["buckets"].items()}
    sock = socket.socket(fileno=sock_fd)
    while True:
        try:
            msg, fds, _flags, _addr = socket.recv_fds(sock, _REPLY_SIZE, 1)
        except OSError:
            return
        if not msg:
            return
        try:
            request = json.loads(msg)
            fd = fds[0]
            hits = []
            for bucket in request["buckets"]:
                scanner = yara_x.Scanner(rules[bucket])   # no time limit: it takes what it takes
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
        finally:
            for extra in fds:
                os.close(extra)
        sock.send(json.dumps(reply).encode())

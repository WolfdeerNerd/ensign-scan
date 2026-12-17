"""Triage's signature search runs yara-x in a sandboxed child, never in Ensign.

Checked here, against a made-up database folder and made-up files:

  * a part is found with yara-x unusable in Ensign's own process: the search
    happened in the child, for a file held in memory and for one searched
    where it is (the second needs Landlock, and is skipped without it);
  * every way the child can fail (stopped by the sandbox, by SIGBUS, any
    other end, an answer that isn't a proper one) shows on each part as
    "The search didn't finish" with the reason, never as "not found";
  * the child's answer is checked field by field: a child taken over writes it;
  * a file too large to hold, on a kernel without Landlock, isn't searched,
    and says why;
  * on a CPU with no list of allowed system calls, yara-x isn't used at all:
    the search without it runs, and says why.

    python3 tests/sigsearch_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import gzip  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import sandbox, sigmatch, yaraengine  # noqa: E402

sigmatch.database_problem = lambda folder: None   # the temporary folders below stand in for ClamAV's
ENGINE = yaraengine.find()
if ENGINE is None:
    # The distribution containers in CI run without it; the main jobs install it.
    print("yara-x isn't installed: every sigsearch test skipped (nothing here can be checked)")
    raise SystemExit(0)
if sandbox.machine() is None:
    raise SystemExit("no list of allowed system calls for this CPU: the child can't run here")


def cvd(members: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, text in members.items():
            data = text.encode("latin-1")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return b"ClamAV-VDB:01 Jan 2026:27000:1:90:x:x:x:0".ljust(512, b" ") + gzip.compress(raw.getvalue())


class _InProcess(Exception):
    pass


class _RefusedScanner:
    """Stands in for yara-x's Scanner in Ensign's own process: any use of it
    there is the bug this file is about."""
    def __init__(self, *args, **kwargs):
        pass

    def max_matches_per_pattern(self, n):
        pass

    def scan(self, *args, **kwargs):
        raise ENGINE.yx.ScanError("yara-x was run in Ensign's own process")

    scan_file = scan


def in_process_refused():
    real = ENGINE.yx.Scanner
    ENGINE.yx.Scanner = _RefusedScanner
    return real


def restore(real) -> None:
    ENGINE.yx.Scanner = real


with tempfile.TemporaryDirectory() as d:
    db = Path(d, "clamav")
    db.mkdir()
    sample = Path(d, "sample.bin")
    sample.write_bytes(b"x" * 1000 + b"EXAMPLE-MARK" + b"y" * 1000 + b"EXAMPLE-MARK")
    (db / "daily.cvd").write_bytes(cvd({
        "daily.ndb": "Win.Test.Mark-1-0:0:*:" + b"EXAMPLE-MARK".hex() + "\n"
                     "Win.Test.Placed-2-0:0:5:" + b"EXAMPLE-MARK".hex() + "\n",
        "daily.ldb": "Win.Test.Two-3-0;Engine:81-255,Target:0;0&1;"
                     + b"EXAMPLE-MARK".hex() + ";" + b"yyyy".hex() + "\n",
    }))

    def loc(name: str, data: bytes | None = None):
        return sigmatch.locate(db, name, sample, sample.stat().st_size, data=data)

    # --- the search happens in the child ---------------------------------------------------------
    real = in_process_refused()
    try:
        for label, whole in (("held in memory", True), ("searched where it is", False)):
            if not whole and sandbox.landlock_abi() < 1:
                print(f"in-child search, {label}: skipped (no Landlock here)")
                continue
            real_whole = sigmatch.read_whole
            sigmatch.read_whole = lambda size, whole=whole: whole
            try:
                sig = loc("Win.Test.Mark-1-0")
            finally:
                sigmatch.read_whole = real_whole
            part = sig.parts[0]
            assert part.searched and part.total == 2, \
                f"the search ran in Ensign's own process ({label}): {part.note!r}"
            assert [m.offset for m in part.matches] == [1000, 2012], part.matches
            assert part.matches[0].preview.startswith("45 58 41 4d 50 4c 45"), part.matches[0]
        # A sample held in memory (report's): its bytes are what's searched, not the file's.
        sig = loc("Win.Test.Mark-1-0", data=b"--EXAMPLE-MARK--")
        assert sig.parts[0].searched and [m.offset for m in sig.parts[0].matches] == [2], sig.parts[0]
        # Where ClamAV requires it: decided in the child, said by Ensign.
        placed = loc("Win.Test.Placed-2-0")
        assert placed.parts[0].note == "Found, but not at byte 5, where ClamAV requires it.", placed.parts[0]
        two = loc("Win.Test.Two-3-0")
        assert two.holds is True and two.parts[1].total > 0, two
    finally:
        restore(real)
    print("search in a sandboxed child test passed ✓")

    from ensign_scan import sigsearch  # noqa: E402

    # --- every way the child fails: said on each part, never "not found" --------------------------
    def fake_child(code: str):
        """A child that runs `code` instead of the real search."""
        return lambda fd, route, owner: [sys.executable, "-I", "-c", code]

    stub = ("import sys, os; sys.stdin.buffer.read(); os.write(1, {reply!r}); os._exit(0)")

    def reply(parts: dict) -> bytes:
        return json.dumps({"parts": parts}).encode()

    good = {"total": 1, "first": [[1000, 12]], "in_window": None, "took": 0.01}
    cases = {
        "stopped by the sandbox": (
            "import os, signal; os.kill(os.getpid(), signal.SIGSYS)", "the sandbox stopped it"),
        "SIGBUS": ("import os, signal; os.kill(os.getpid(), signal.SIGBUS)", "the file changed while"),
        "other end": ("import os; os._exit(9)", "ended unexpectedly (exit code 9)"),
        "no answer": ("import os; os._exit(0)", "gave no answer"),
        "not JSON": (stub.format(reply=b"{not json"), "wasn't a proper one"),
        "unknown part": (stub.format(reply=reply({"p0": good, "p9": good})), "wasn't a proper one"),
        "offset outside": (stub.format(reply=reply({"p0": dict(good, first=[[999999, 12]])})),
                           "wasn't a proper one"),
        "offset at the end": (stub.format(reply=reply({"p0": dict(good, first=[[2024, 0]])})),
                              "wasn't a proper one"),
        "too many shown": (stub.format(reply=reply({"p0": dict(good, first=[[1000, 12], [2012, 12]])})),
                           "wasn't a proper one"),
        "unsorted": (stub.format(reply=reply({"p0": dict(good, total=2, first=[[2012, 12], [1000, 12]])})),
                     "wasn't a proper one"),
        "window not asked": (stub.format(reply=reply({"p0": dict(good, in_window=True)})),
                             "wasn't a proper one"),
        "negative count": (stub.format(reply=reply({"p0": dict(good, total=-1, first=[])})),
                           "wasn't a proper one"),
        "allowance (MemoryError)": ("import sys, os; sys.stdin.buffer.read(); os._exit(5)", "memory allowance"),
        "allowance (Rust's abort)": (
            "import sys, os, signal; sys.stdin.buffer.read(); "
            "os.write(2, b'memory allocation of 25165824 bytes failed\\n'); os.kill(os.getpid(), signal.SIGSYS)",
            "memory allowance"),
        "too long": ("import sys, os; sys.stdin.buffer.read(); os.write(1, b' ' * 70000); os._exit(0)",
                     "too long"),
        "error name": ("import sys, os; sys.stdin.buffer.read(); os.write(2, b'ensign search: KeyError\\n');"
                       " os._exit(4)", "failed with an error (KeyError)"),
    }
    real_argv = sigsearch._child_argv
    try:
        for what, (code, words) in cases.items():
            sigsearch._child_argv = fake_child(code)
            part = loc("Win.Test.Mark-1-0").parts[0]
            assert part.note and part.note.startswith("The search didn't finish:") and words in part.note, \
                f"{what}: the part didn't say the search failed: {part.note!r}"
            assert not part.searched and not part.matches and part.total == 0, f"{what}: {part}"
            assert part.note != sigmatch.NOT_IN_RAW, f"{what}: a failed search read as not found"
        # yara-x's own error on one part: that part only.
        sigsearch._child_argv = fake_child(stub.format(reply=reply({"p0": {"error": "ScanError: boom\x1b[2J"}})))
        part = loc("Win.Test.Mark-1-0").parts[0]
        assert part.note == "The search didn't finish: ScanError: boom\\x1b[2J.", part.note
        # A proper answer from a stand-in: taken as given (the parent's own words, its own previews).
        sigsearch._child_argv = fake_child(stub.format(reply=reply({"p0": good})))
        part = loc("Win.Test.Mark-1-0").parts[0]
        assert part.searched and part.total == 1 and part.matches[0].offset == 1000, part
    finally:
        sigsearch._child_argv = real_argv
    print("child failures said test passed ✓")

    # --- a file too large to hold, without Landlock: not searched, and why -------------------------
    real_abi, real_whole = sandbox.landlock_abi, sigmatch.read_whole
    sandbox.landlock_abi, sigmatch.read_whole = (lambda: 0), (lambda size: False)
    try:
        part = loc("Win.Test.Mark-1-0").parts[0]
        assert not part.searched and part.note and "Landlock" in part.note, part.note
        assert part.note.startswith("Not searched:"), part.note
    finally:
        sandbox.landlock_abi, sigmatch.read_whole = real_abi, real_whole
    # Held in memory, the child needs no Landlock (no call it may make names a file).
    sandbox.landlock_abi = lambda: 0
    try:
        part = loc("Win.Test.Mark-1-0").parts[0]
        assert part.searched and part.total == 2, part
    finally:
        sandbox.landlock_abi = real_abi
    print("no Landlock test passed ✓")

    # --- no list of system calls for this CPU: yara-x isn't used, and that's said ------------------
    real_machine = sandbox.machine
    sandbox.machine = lambda: None
    real = in_process_refused()
    try:
        sig = loc("Win.Test.Mark-1-0")
        part = sig.parts[0]
        assert part.searched and part.total == 2, f"the search without yara-x didn't run: {part}"
        assert sig.note and "yara-x wasn't used" in sig.note, sig.note
    finally:
        sandbox.machine = real_machine
        restore(real)
    print("no system-call list test passed ✓")

print("\nAll sigsearch tests passed ✓")

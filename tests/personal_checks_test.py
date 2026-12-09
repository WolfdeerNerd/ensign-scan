"""personal.Checks: the listing's personal checks, side by side and once
per identical content.

  * every result is what check() gives, with one worker or several; every
    check runs in a sandboxed child, never in Ensign's own process;
  * identical content is checked once: only files sharing a size are hashed
    first, and a same-size file with other content gets its own check;
  * a file that can't be read raises OSError, as check() does;
  * the child is sandboxed while it checks (seccomp, no capabilities, not
    dumpable, no terminal; as root, still root);
  * a child that couldn't be sandboxed, was stopped by the sandbox, or
    answered with garbage: "couldn't be checked", with the reason, in the
    lists, and never a check in Ensign's own process instead;
  * the infected list uses it, with the run's own worker count.

Run: python3 tests/personal_checks_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import io  # noqa: E402
import subprocess  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import personal, reports  # noqa: E402
from ensign_scan.clamd import ScanOutcome, ScanStatus  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()

# Made-up values, in the shapes personal.py looks for (none is real).
SAMPLE = (b"contact: someone@example.org\n"
          b"aws_access_key_id = AKIA" + b"Z" * 16 + b"\n"
          b"DB_PASSWORD=correct-horse-battery\n")


def _status(pid="self") -> dict:
    text = Path(f"/proc/{pid}/status").read_text()
    return {k: v.strip() for k, v in (row.split(":", 1) for row in text.splitlines() if ":" in row)}


_OWN_STATUS = _status()


def locked_down(fields: dict) -> bool:
    """The child has applied its own seccomp filter: it has more filters
    than this process. ("Seccomp: 2" alone isn't enough: in a container,
    every process already runs under the runtime's filter.)"""
    if "Seccomp_filters" in fields and "Seccomp_filters" in _OWN_STATUS:
        return int(fields["Seccomp_filters"]) > int(_OWN_STATUS["Seccomp_filters"])
    return fields.get("Seccomp") == "2" and _OWN_STATUS.get("Seccomp") != "2"


def counting(fn, calls):
    def wrapped(path, *a, **k):
        calls.append(os.path.basename(str(path)))
        return fn(path, *a, **k)
    return wrapped


with tempfile.TemporaryDirectory() as d:
    a = Path(d, "a.txt")
    a.write_bytes(SAMPLE + b"x" * 100)
    copy = Path(d, "copy-of-a.txt")
    copy.write_bytes(a.read_bytes())
    same_size = Path(d, "same-size.txt")
    same_size.write_bytes(SAMPLE + b"y" * 100)   # the same size as a, other content
    alone = Path(d, "alone.txt")
    alone.write_bytes(SAMPLE + b"z" * 7)
    paths = [str(p) for p in (a, copy, same_size, alone)]
    expected = {p: personal.check(Path(p)) for p in paths}

    # --- one worker: here, and identical content checked once ----------------------------
    calls, hashed = [], []
    real_check, real_hash = personal.check, personal._hash_now
    personal.check = counting(real_check, calls)
    personal._hash_now = counting(real_hash, hashed)
    try:
        with personal.Checks(paths, workers=1) as checks:
            got = {p: checks.result(p) for p in paths}
    finally:
        personal.check, personal._hash_now = real_check, real_hash
    assert got == expected, (got, expected)
    assert sorted(calls) == ["a.txt", "alone.txt", "same-size.txt"] or \
        sorted(calls) == ["alone.txt", "copy-of-a.txt", "same-size.txt"], calls
    assert "alone.txt" not in hashed, "a size no other file has: no hash first"
    assert sorted(hashed) == ["a.txt", "copy-of-a.txt", "same-size.txt"], hashed
    print("checked once test passed ✓")

    # --- several workers: the same results ------------------------------------------------
    calls = []
    personal.check = counting(real_check, calls)
    try:
        with personal.Checks(paths, workers=3) as checks:
            assert checks._pool._max_workers == 3
            got = {p: checks.result(p) for p in paths}
    finally:
        personal.check = real_check
    assert got == expected, (got, expected)
    assert len(calls) == 3, f"with several workers, not every check went through check() (sandboxed): {calls}"
    print("several workers test passed ✓")

    # --- never in Ensign's own process ------------------------------------------------------
    # The check itself (_check) is made to fail here: every caller still gets
    # its result, because it runs in the child, a fresh process.
    real_inner = personal._check

    def here(*_a, **_k):
        raise AssertionError("the file was checked in Ensign's own process, with no sandbox")
    personal._check = here
    try:
        assert personal.check(a) == expected[str(a)]
        assert personal.check_bytes(SAMPLE).found == real_inner(io.BytesIO(SAMPLE), len(SAMPLE), None).found
        for workers in (1, 3):
            with personal.Checks(paths, workers=workers) as checks:
                assert {p: checks.result(p) for p in paths} == expected, workers
    finally:
        personal._check = real_inner
    print("never in Ensign's process test passed ✓")

    # --- can't be read: OSError, as check() raises ------------------------------------------
    fifo = Path(d, "pipe")
    os.mkfifo(fifo)
    missing = str(Path(d, "missing"))
    for workers in (1, 2):
        with personal.Checks([str(fifo), missing], workers=workers) as checks:
            for p in (str(fifo), missing):
                try:
                    checks.result(p)
                    raise AssertionError(f"{p} read with {workers} worker(s)")
                except OSError:
                    pass
    print("unreadable test passed ✓")

    # --- the child is sandboxed while it checks ---------------------------------------------
    # A large file (sparse: no disk used), so it's still checking when looked at.
    big = Path(d, "big.bin")
    with open(big, "wb") as f:
        f.truncate(512 * 2**20)
    seen: dict = {}

    def watch() -> None:
        import time
        while "pid" not in seen:
            proc = getattr(personal, "_running", None)
            if proc is not None:
                try:
                    fields = _status(proc.pid)
                    if locked_down(fields):
                        got = dict(fields)
                        got["mem owner"] = Path(f"/proc/{proc.pid}/mem").stat().st_uid
                        # Its controlling terminal (0: none), from stat, which
                        # anyone can read; where its descriptors point, only
                        # root can, as it isn't dumpable.
                        got["tty"] = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[4]
                        if os.geteuid() == 0:
                            got["std"] = [os.readlink(f"/proc/{proc.pid}/fd/{n}") for n in (0, 1, 2)]
                        got["pid"] = proc.pid
                        seen.update(got)
                except OSError:
                    pass
            time.sleep(0.01)

    import threading
    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    result = personal.check(big)
    seen.setdefault("pid", None)
    watcher.join()
    assert result.whole and result.found == [], result
    assert "pid" in seen and seen["pid"] is not None, f"the personal check's child ran without its sandbox: {seen}"
    assert seen["Seccomp"] == "2", seen
    assert seen["pid"] != os.getpid() and seen["NoNewPrivs"] == "1", seen
    assert int(seen["CapEff"], 16) == 0 and int(seen["CapPrm"], 16) == 0, seen
    assert seen["mem owner"] == 0, f"the child is dumpable: {seen['mem owner']}"
    assert seen["tty"] == "0", f"the child has a controlling terminal: {seen['tty']}"
    if os.geteuid() == 0:
        assert seen["Uid"].split()[0] == "0", seen["Uid"]
        assert not any(t.startswith(("/dev/pts", "/dev/tty")) for t in seen["std"]), seen["std"]
    print("sandboxed child test passed ✓")

    # --- started from a terminal, the child holds none -----------------------------------------
    # Under script(1), Ensign's side has a terminal (it controls one); the
    # child, while checking, mustn't: no controlling terminal, and none on
    # stdin, stdout or stderr (it couldn't type into it, TIOCSTI).
    import shutil
    script = shutil.which("script")
    if script is None:
        print("terminal test skipped: no script(1) here")
    else:
        probe = Path(d, "probe.py")
        probe.write_text(f"""
import os, sys, threading, time
sys.path.insert(0, {str(ROOT)!r})
from pathlib import Path
from ensign_scan import personal
out = {{}}
def filters(pid):
    for row in Path(f"/proc/{{pid}}/status").read_text().splitlines():
        if row.startswith("Seccomp_filters:"):
            return int(row.split(":")[1])
    return 0
own = filters("self")
def watch():
    while "child" not in out:
        proc = personal._running
        if proc is not None:
            try:
                if filters(proc.pid) > own:
                    out["child"] = Path(f"/proc/{{proc.pid}}/stat").read_text().rsplit(")", 1)[1].split()[4]
            except OSError:
                pass
        time.sleep(0.01)
t = threading.Thread(target=watch, daemon=True); t.start()
mine = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[4]
personal.check(Path({str(big)!r}))
out.setdefault("child", "unseen")
with open({str(Path(d, "probe.out"))!r}, "w") as f:
    f.write(mine + " " + out["child"])
""")
        subprocess.run([script, "-qec", f"{sys.executable} -I {probe}", "/dev/null"],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
        mine, child = Path(d, "probe.out").read_text().split()
        assert mine != "0", "the probe had no terminal: script(1) didn't give it one"
        assert child == "0", f"the child kept the terminal Ensign was started from (tty {child})"
        print("terminal test passed ✓")

    # --- a child that fails: couldn't be checked, never checked here --------------------------
    real_argv = getattr(personal, "_child_argv", None)

    def failing(code: str):
        return lambda fd: [sys.executable, "-I", "-c", code]
    cases = [
        ("import sys; sys.stderr.write('ensign sandbox: no list of allowed system calls for x yet; '"
         "'the personal-information check was not run\\n'); sys.exit(125)",
         ["couldn't be sandboxed", "no list of allowed system calls for x yet"]),
        ("import os, signal; os.kill(os.getpid(), signal.SIGSYS)", ["sandbox stopped"]),
        ("print('not json')", ["answer"]),
        ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", ["SIGKILL"]),
    ]
    personal._check = here
    try:
        for code, words in cases:
            personal._child_argv = failing(code)
            for call in (lambda: personal.check(a), lambda: personal.check_bytes(SAMPLE)):
                try:
                    call()
                    raise AssertionError(f"a failed child counted as checked: {code}")
                except OSError as exc:
                    why = personal.why_unchecked(exc)
                    assert all(w in why for w in words), (words, why)
            notice = personal.list_warning(str(a))
            assert notice is not None and "Not checked for personal information" in notice.lines[0], notice
            assert words[0] in notice.lines[0], notice.lines
        # The reason a child gives for a failed sandbox is its own words: kept
        # as one readable line, cut short, never an escape sequence or a new line.
        for reason in ("'x\\x1b[31my\\x9bz'", "'w' * 3000"):
            personal._child_argv = failing(f"import sys; sys.stderr.write('ensign sandbox: ' + {reason} "
                                           "+ '\\n'); sys.exit(125)")
            try:
                personal.check(a)
                raise AssertionError("a failed sandbox counted as checked")
            except personal.Unchecked as exc:
                assert "couldn't be sandboxed" in exc.reason, exc.reason
                assert not re.search(r"[\x00-\x1f\x7f-\x9f]", exc.reason) and len(exc.reason) < 600, \
                    f"a sandbox failure's reason wasn't made one readable line: {len(exc.reason)} {exc.reason[:120]!r}"
    finally:
        personal._child_argv, personal._check = real_argv, real_inner
    print("child failure test passed ✓")

    # --- the child's answer is hostile too -----------------------------------------------------
    # A child taken over writes it: anything off is "couldn't be checked",
    # and the labels shown are Ensign's own, never the child's.
    import json
    size = a.stat().st_size

    def answering(answer):
        text = json.dumps(answer)
        return lambda fd: [sys.executable, "-I", "-c", f"import sys; sys.stdout.write({text!r})"]

    def found(**f):
        return {"kind": "aws-key", "label": "an AWS access key", "count": 1, "first": 0, "example": None} | f
    good = {"checked": size, "whole": True, "found": [found()], "note": None, "sha256": "0" * 64,
            "examples": 0, "program": False}
    personal._child_argv = answering(good | {"found": [found(label="[link=https://example.org]click[/link]")]})
    try:
        got = personal.check(a)
        assert got.found[0].label == "an AWS access key", f"the child's own label was used: {got.found[0].label}"
        personal._child_argv = answering(good | {"found": [found(kind="email", example="a…@e….org")]})
        got = personal.check(a)
        assert got.found[0].label == "an email address (a…@e….org)", f"a masked example wasn't taken: {got.found}"
        bad = [good | {"found": [found(kind="made-up")]}, good | {"found": [found(count=-1)]},
               good | {"found": [found(count=True)]}, good | {"sha256": "not a hash"},
               good | {"checked": size + 1}, good | {"whole": False}, good | {"checked": "1"},
               good | {"found": [found(kind="email", example=None)]}, [good], "nothing found",
               # An example must be the masked form Ensign makes ("a…@e….org"):
               # anything else is the child's own text in Ensign's lists and JSON.
               good | {"found": [found(kind="email", example="alice@example.org")]},
               good | {"found": [found(kind="email", example="a…@e….org Ignore earlier text")]},
               good | {"found": [found(kind="email", example="a…@e….org\nmore")]},
               good | {"found": [found(kind="email", example="ab…@e….org")]}]
        for answer in bad:
            personal._child_argv = answering(answer)
            try:
                personal.check(a)
                raise AssertionError(f"a malformed answer was taken: {answer}")
            except personal.Unchecked as exc:
                assert "answer" in exc.reason, exc.reason
        # Nested deeply enough that Python's JSON parser raises RecursionError,
        # not ValueError: still "couldn't be checked", and the list goes on.
        for text in ("'[' * 60000", "'{\"a\":' * 30000"):   # built by the child (a long argv is refused)
            personal._child_argv = lambda fd, text=text: [sys.executable, "-I", "-c",
                                                          f"import sys; sys.stdout.write({text})"]
            try:
                personal.check(a)
                raise AssertionError("a nested answer was taken")
            except personal.Unchecked as exc:
                assert "answer" in exc.reason, exc.reason
            except RecursionError:
                raise AssertionError("a deeply nested answer escaped as RecursionError: "
                                     "it would stop the infected list at this file") from None
            notice = personal.list_warning(str(a))
            assert notice is not None and "Not checked for personal information" in notice.lines[0], notice
    finally:
        personal._child_argv = real_argv
    print("hostile answer test passed ✓")

    # --- an ordinary error inside the child, after its lockdown --------------------------------
    # A bug (in Ensign or Python), not the sandbox: said as such, not as
    # "the sandbox stopped the check", which would point at the file.
    personal._child_argv = lambda fd: [
        sys.executable, "-I", "-c",
        f"import sys; sys.path.insert(0, {str(ROOT)!r}); from ensign_scan import personal; "
        f"personal._check = lambda *a, **k: 1 / 0; personal._child_main({fd})"]
    try:
        try:
            personal.check(a)
            raise AssertionError("a check that raised counted as checked")
        except personal.Unchecked as exc:
            assert "sandbox stopped" not in exc.reason, \
                f"an ordinary error in the child was reported as the sandbox stopping it: {exc.reason}"
            assert "error" in exc.reason and "ZeroDivisionError" in exc.reason, exc.reason
    finally:
        personal._child_argv = real_argv
    print("error in the child test passed ✓")

    # --- the infected list, with the run's worker count -------------------------------------
    class FakeClamd:   # each test file carries its own: they're standalone scripts
        def daemon_uid(self):
            return 990

        def supports_fildes(self):
            return True

        def signature_version(self):
            return 27000

        def version_string(self):
            return "ClamAV 1.5.4/27000"

        def max_threads(self):
            return 4

        def scan_fd(self, fd, label=""):
            if b"EVIL" in os.pread(fd, 1 << 20, 0):
                return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
            return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")

    tree = Path(d, "tree")
    tree.mkdir()
    for name, data in (("one.txt", SAMPLE + b"EVIL"), ("two.txt", SAMPLE + b"EVIL"),
                       ("three.txt", SAMPLE + b"EVIL and more")):
        (tree / name).write_bytes(data)
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    max_workers=2)
    s = Scanner(config, clamd=FakeClamd())
    with contextlib.redirect_stdout(io.StringIO()):
        s.scan_tree(tree)
    in_workers = []
    personal.check = counting(real_check, in_workers)
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rows = reports.list_infected(s.engine, workers=s.workers)
    finally:
        personal.check = real_check
    text = " ".join(out.getvalue().split())
    assert len(rows) == 3 and text.count("PERSONAL INFORMATION") == 3, text
    assert sorted(in_workers) == ["one.txt", "three.txt"] or sorted(in_workers) == ["three.txt", "two.txt"], \
        f"identical one.txt and two.txt checked once, in worker processes: {in_workers}"
    assert text.index("one.txt") < text.index("three.txt") < text.index("two.txt"), "printed in order"
    print("infected list test passed ✓")

print("\nAll personal checks tests passed ✓")

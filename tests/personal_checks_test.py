"""personal.Checks: the listing's personal checks, side by side and once
per identical content.

  * every result is what check() gives, whether it ran here (one worker) or
    in a worker process;
  * identical content is checked once: only files sharing a size are hashed
    first, and a same-size file with other content gets its own check;
  * a file that can't be read raises OSError, as check() does;
  * a worker process that fails is never a skipped check: it's done here;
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
import os  # noqa: E402
import subprocess  # noqa: E402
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

    # --- worker processes: the same results -----------------------------------------------
    real_worker = personal._in_worker
    in_workers = []
    personal._in_worker = counting(real_worker, in_workers)
    try:
        with personal.Checks(paths, workers=3) as checks:
            assert checks._pool._max_workers == 3
            got = {p: checks.result(p) for p in paths}
    finally:
        personal._in_worker = real_worker
    assert got == expected, (got, expected)
    assert len(in_workers) == 3, in_workers
    print("worker processes test passed ✓")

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

    # --- a worker that fails: checked here instead ------------------------------------------
    real_run = subprocess.run
    subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a, 1, b"", b"boom")
    try:
        assert personal._in_worker(str(a)) == expected[str(a)], "never skipped"
    finally:
        subprocess.run = real_run
    subprocess.run = lambda *a, **k: subprocess.CompletedProcess(a, 0, b"not json", b"")
    try:
        assert personal._in_worker(str(a)) == expected[str(a)], "garbage output: checked here"
    finally:
        subprocess.run = real_run
    print("worker failure test passed ✓")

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
    in_workers.clear()
    personal._in_worker = counting(real_worker, in_workers)
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rows = reports.list_infected(s.engine, workers=s.workers)
    finally:
        personal._in_worker = real_worker
    text = " ".join(out.getvalue().split())
    assert len(rows) == 3 and text.count("PERSONAL INFORMATION") == 3, text
    assert sorted(in_workers) == ["one.txt", "three.txt"] or sorted(in_workers) == ["three.txt", "two.txt"], \
        f"identical one.txt and two.txt checked once, in worker processes: {in_workers}"
    assert text.index("one.txt") < text.index("three.txt") < text.index("two.txt"), "printed in order"
    print("infected list test passed ✓")

print("\nAll personal checks tests passed ✓")

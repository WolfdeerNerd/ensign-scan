"""Every file's raw bytes are scanned, even when ClamAV types it as HTML.

For a file ClamAV types as HTML, it scans only the normalised text
(lowercased, whitespace and tags changed), never the raw bytes, so an
"any file" signature with an uppercase letter can't match it. An HTML tag
near the start of any file is enough. So every clamscan run is made twice:
as before, and with --scan-html=no, which scans the raw bytes. Checked here:

  * with a stand-in clamscan that behaves that way: a marker behind an HTML
    tag is found (by the raw pass), and said so;
  * how the two passes' answers combine: a signature from either counts; a
    file is clean only if both say so; an error in either stands;
  * each file is reported once, after both passes;
  * with the real clamscan, if installed: a made-up signature behind a
    `<script>` tag, plain and inside a compressed ZIP, is found;
  * the upgrade: every earlier verdict is scanned again once, and the
    sweep's results are swept again.

    python3 tests/raw_pass_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import contextlib  # noqa: E402
import dataclasses  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import clamd as clamd_mod, trust as trust_mod  # noqa: E402
from ensign_scan.clamd import DEFAULT_LIMITS, ScanOutcome  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402

combine = getattr(clamd_mod, "with_raw_pass", None)
assert combine is not None, "clamscan isn't run a second time for the raw bytes (no with_raw_pass)"
assert clamd_mod.RAW_PASS == "--scan-html=no", clamd_mod.RAW_PASS

# --- how the two passes combine -------------------------------------------------------------------
clean = ScanOutcome(ScanStatus.CLEAN, "clamscan: OK")
hit_a = ScanOutcome(ScanStatus.INFECTED, "clamscan: Test.A FOUND", "Test.A")
hit_b = ScanOutcome(ScanStatus.INFECTED, "clamscan: Test.B FOUND", "Test.B")
error = ScanOutcome(ScanStatus.ERROR, "clamscan: Can't allocate memory ERROR")
partial = ScanOutcome(ScanStatus.INCOMPLETE, "clamscan: Heuristics.Limits.Exceeded.MaxScanTime FOUND",
                      "Heuristics.Limits.Exceeded.MaxScanTime")

got = combine(clean, clean)
assert got.status is ScanStatus.CLEAN and got.raw == "clamscan: OK", got
got = combine(clean, hit_a)
assert got.status is ScanStatus.INFECTED and got.threat_name == "Test.A", got
assert "--scan-html=no" in got.raw, f"a find only the raw pass made says so: {got.raw}"
got = combine(hit_a, hit_b)
assert got.signatures == [("Test.A", "clamav"), ("Test.B", "clamav")], got
assert got.raw.startswith("clamscan: Test.A FOUND") and "Test.B" in got.raw, got.raw
got = combine(hit_a, hit_a)
assert got == hit_a, f"the same answer twice is that answer: {got}"
got = combine(hit_a, error)
assert got.status is ScanStatus.INFECTED and "Can't allocate memory" in got.raw, \
    f"a hit stays a hit, and the other pass's error is kept: {got}"
for first, second in ((clean, error), (error, clean)):
    got = combine(first, second)
    assert got.status is ScanStatus.ERROR, f"clean only if both passes say so: {got}"
    if first is clean:
        assert "--scan-html=no" in got.raw, f"an error in the raw pass says it was that pass: {got.raw}"
got = combine(clean, partial)
assert got.status is ScanStatus.INCOMPLETE and got.threat_name == partial.threat_name, got
got = combine(partial, clean)
assert got == partial, got
print("combining the two passes test passed ✓")

# --- a stand-in clamscan that skips raw bytes in "HTML" files, as ClamAV does ---------------------
# A shell script, which the sandbox's list of system calls (clamscan's own)
# isn't meant for: run outside it, as clamscan_only_test's stand-ins are. The
# real-clamscan part below runs in the sandbox, as Ensign does.
clamd_mod.SANDBOX = False
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    stand_in.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> "$(dirname "$0")/runs"\n'
        'raw=no; for a in "$@"; do [ "$a" = "--scan-html=no" ] && raw=yes; done\n'
        'for a in "$@"; do case "$a" in /proc/self/fd/*)\n'
        '  c="$(cat "$a")"\n'
        '  case "$c" in\n'
        '    RAWERR*) if [ $raw = yes ]; then echo "$a: Can'"'"'t allocate memory ERROR"; else echo "$a: OK"; fi ;;\n'
        '    "<script>"*MARK*) if [ $raw = yes ]; then echo "$a: Test.Mark FOUND"; else echo "$a: OK"; fi ;;\n'
        '    *MARK*) echo "$a: Test.Mark FOUND" ;;\n'
        '    *) echo "$a: OK" ;;\n'
        '  esac ;; esac; done\n')
    stand_in.chmod(0o755)
    files = {"plain.txt": b"some MARK here", "page.html": b"<script>x</script> MARK",
             "fine.txt": b"nothing", "rawerr.bin": b"RAWERR"}
    fds = {}
    for name, data in files.items():
        Path(d, name).write_bytes(data)
        fds[name] = os.open(Path(d, name), os.O_RDONLY)
    told: list[int] = []
    real_find = clamd_mod.find_clamscan
    clamd_mod.find_clamscan = lambda: (str(stand_in), None)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            got = clamd_mod.scan_fds_with_clamscan(list(fds.values()), DEFAULT_LIMITS,
                                                   on_result=lambda fd, o: told.append(fd))
    finally:
        clamd_mod.find_clamscan = real_find
        for fd in fds.values():
            os.close(fd)
    by = {name: got[fd] for name, fd in fds.items()}
    assert by["page.html"].status is ScanStatus.INFECTED, \
        f"a marker behind an HTML tag was missed: {by['page.html']}"
    assert "--scan-html=no" in by["page.html"].raw, by["page.html"].raw
    assert by["plain.txt"].status is ScanStatus.INFECTED and "--scan-html=no" not in by["plain.txt"].raw, \
        by["plain.txt"]
    assert by["fine.txt"].status is ScanStatus.CLEAN, by["fine.txt"]
    assert by["rawerr.bin"].status is ScanStatus.ERROR, f"an error in the raw pass stands: {by['rawerr.bin']}"
    assert sorted(told) == sorted(fds.values()), f"every file reported exactly once: {told}"
    runs = Path(d, "runs").read_text().splitlines()
    assert len(runs) == 2 and "--scan-html=no" not in runs[0] and "--scan-html=no" in runs[1], runs
clamd_mod.SANDBOX = True
print("raw pass with a stand-in clamscan test passed ✓")

# --- the real clamscan, if installed --------------------------------------------------------------
if not shutil.which("clamscan", path=trust_mod.SYSTEM_PATH) or clamd_mod.find_clamscan()[0] is None:
    print("real clamscan: skipped (not installed)")
else:
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "db")
        db.mkdir()
        (db / "test.ndb").write_text("Test.Upper-1:0:*:" + b"EXAMPLE-MARK-RAW".hex() + "\n")
        body = b"<script>var a=1;</script>\nEXAMPLE-MARK-RAW\n"
        Path(d, "page.txt").write_bytes(body)
        with zipfile.ZipFile(Path(d, "inside.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("inner.html", body * 50)
        Path(d, "fine.txt").write_bytes(b"<script>var a=1;</script>\nnothing here\n")
        names = ("page.txt", "inside.zip", "fine.txt")
        fds = [os.open(Path(d, n), os.O_RDONLY) for n in names]
        limits = dataclasses.replace(DEFAULT_LIMITS, database_dir=str(db))
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                got = clamd_mod.scan_fds_with_clamscan(fds, limits)
        finally:
            for fd in fds:
                os.close(fd)
        by = dict(zip(names, (got[fd] for fd in fds), strict=True))
        for name in ("page.txt", "inside.zip"):
            assert by[name].status is ScanStatus.INFECTED and by[name].threat_name == "Test.Upper-1.UNOFFICIAL", \
                f"{name}: the raw bytes weren't scanned: {by[name]}"
        assert by["fine.txt"].status is ScanStatus.CLEAN, by["fine.txt"]
    print("raw pass with the real clamscan test passed ✓")

# --- the upgrade: every earlier verdict once more; the sweep's results swept again ----------------
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "system.db")
    engine = make_engine(f"sqlite:///{path}")
    rows = {
        "clean.txt": ("clean", "clamscan: OK"),
        "hit.exe": ("infected", "clamscan: Test.Evil FOUND"),
        "allowed.dll": ("allowed", "clamscan: Test.Evil FOUND"),
        "big.iso": ("incomplete", "clamscan: Heuristics.Limits.Exceeded.MaxFileSize FOUND"),
        "swept-hit.img": ("infected", "sweep: Test.Evil FOUND in bytes 0-10 of 99."),
        "swept.img": ("incomplete", "swept: nothing found in the raw bytes (9 slices); not a full scan"),
        "broken.bin": ("error", "clamscan: no result"),
        "pending.txt": ("pending", None),
    }
    with Session(engine) as session:
        for name, (status, result) in rows.items():
            session.add(FileRecord(filepath=f"/home/USER/{name}", filename=name, file_hash="aa",
                                   scan_status=status, scan_result=result, ctime_ns=123, sig_version=27000))
        session.commit()
    engine.dispose()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 8")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        got = {r.filename: (r.ctime_ns, r.sig_version) for r in session.query(FileRecord)}
    again = {name for name, (c, _v) in got.items() if c is None}
    assert again == {"clean.txt", "hit.exe", "allowed.dll", "big.iso"}, \
        f"every earlier clamscan verdict is scanned again once: {got}"
    reswept = {name for name, (_c, v) in got.items() if v is None}
    assert reswept == {"swept-hit.img", "swept.img"}, f"the sweep's results are swept again: {got}"
    engine.dispose()
print("raw pass upgrade test passed ✓")

print("\nAll raw_pass tests passed ✓")

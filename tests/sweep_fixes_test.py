"""Fixes from the full sweep: three ways a file could end up clean, or
unscanned without a word.
Run: python3 tests/sweep_fixes_test.py   (as your normal user)

1. clamscan's lines for one file: clean only if every one is "OK", not
   just the last.
2. --clamscan-debug: files whose debug log said ClamAV stopped short are
   re-scanned to pin the line to one file. If the re-scan doesn't say it
   again, those files stay not fully scanned; they don't come back clean.
3. With never_open_credentials off, files Ensign skipped as credential
   files are sent to be scanned. If that can't be done, the run says so.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import clamd  # noqa: E402
from ensign_scan.clamd import ScanOutcome, _clamscan_verdict  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import ScanStatus  # noqa: E402

# --- 1. Clean only if every line for the file is "OK" ----------------------------
assert _clamscan_verdict(["OK"], "").status is ScanStatus.CLEAN
odd = _clamscan_verdict(["Excluded", "OK"], "")
assert odd.status is not ScanStatus.CLEAN, f"a file with an unexpected line before its \"OK\" was clean: {odd}"
assert _clamscan_verdict(["OK", "OK"], "").status is ScanStatus.CLEAN

# --- 2. A debug line the re-scan can't pin to a file: not clean --------------------
calls = []


def fake_run(base, fds, run_as, what, settle, outcomes, logs=None):
    """clamscan says "OK" for every file; only the first run with --debug
    logs that ClamAV stopped short, and the re-scans to pin it don't."""
    debug = "--debug" in base
    calls.append(("debug" if debug else "plain", list(fds)))
    for fd in fds:
        settle(fd, ScanOutcome(ScanStatus.CLEAN, "clamscan: OK"))
    if logs is not None:
        first_debug_run = sum(1 for kind, _ in calls if kind == "debug") == 1
        logs.append((list(fds), {"couldn't unpack a part"} if first_debug_run else set()))


real_run = clamd._run_until_done
clamd._run_until_done = fake_run
try:
    got = {}
    clamd._run_checked(["clamscan", "--debug"], [10, 11, 12], None, "test", got.__setitem__, got)
finally:
    clamd._run_until_done = real_run
assert set(got) == {10, 11, 12}, got
cleaned = [fd for fd, o in got.items() if o.status is ScanStatus.CLEAN]
assert not cleaned, (f"ClamAV's debug log said it stopped short in this group, the re-scan couldn't say "
                     f"which file, and these came back clean: {cleaned}")
assert all(o.status is ScanStatus.INCOMPLETE and "couldn't unpack a part" in o.raw for o in got.values()), got

# --- 3. Credential files that can't be sent to be scanned: said -------------------
from ensign_scan.scanner import Scanner  # noqa: E402

work = Path(tempfile.mkdtemp())
(work / "data").mkdir()
cfg = work / "config.toml"
cfg.write_text(f'data_dir = "{work / "data"}"\nnever_open_credentials = false\n')
s = Scanner(Config.load(cfg), clamd=None)


class Broken:
    def begin(self):
        raise OSError(5, "Input/output error")


real_engine, s.engine = s.engine, Broken()
try:
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        s._unclassify()
finally:
    s.engine = real_engine
out = " ".join(buf.getvalue().split())
assert "Input/output error" in out and "credential" in out.lower(), \
    f"files skipped as credential files couldn't be sent to be scanned, and nothing on screen said so: {out!r}"
real_engine.dispose()

print("All sweep fix tests passed ✓")

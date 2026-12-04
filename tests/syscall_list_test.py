"""clamscan's system calls are all on the sandbox's list (ensign_scan/sandbox.py).

The sandbox kills clamscan the moment it makes a system call that isn't on
its list. A ClamAV or C-library update can start using a new one; then every
scan stops with an error (never "clean"), until the list is updated. This
test finds that first, and names the call: it runs Ensign's own clamscan
command lines (in-memory batches, files on disk, an archive to unpack, the
debug log, stdin) under strace, without the sandbox, and checks every call
traced against the list for this CPU.

The weekly CI run does this on the newest Arch packages and on ARM, so a new
call shows up there before it shows up on someone's machine.

Needs strace and a real clamscan; skipped with a note otherwise.

    python3 tests/syscall_list_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import glob  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402
import platform  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402

from ensign_scan import clamd as clamd_mod, sandbox  # noqa: E402
from ensign_scan.clamd import ClamdLimits, ScanStatus  # noqa: E402

clamscan, _why = clamd_mod.find_clamscan()
strace = shutil.which("strace")
if not clamscan or not strace:
    print(f"System-call list test skipped: no {'clamscan' if not clamscan else 'strace'} here")
    raise SystemExit(0)
if sandbox.machine() is None:
    raise SystemExit(f"no system-call list for {platform.machine()}: every scan here would fail")
allowed = set(sandbox._ARCHES[sandbox.machine()][1])

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
CALL = re.compile(r"^(?:\d+\s+)?([a-z_0-9]+)\(")

with tempfile.TemporaryDirectory() as d:
    db = _Path(d, "db")
    db.mkdir()
    (db / "t.hdb").write_text(f"{hashlib.md5(EICAR).hexdigest()}:{len(EICAR)}:T.Eicar\n")
    mark = b"ensign-syscall-marker"
    (db / "t.ndb").write_text(f"T.Any:0:*:{mark.hex()}\nT.Html:3:*:{mark.hex()}\n")

    files = {"eicar": EICAR, "clean": b"hello\n",
             "page.html": b"<html><body><p>" + mark.upper() + b"</p></body></html>\n"}
    with zipfile.ZipFile(_Path(d, "archive.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("inner/eicar.txt", EICAR)
    for name, data in files.items():
        _Path(d, name).write_bytes(data)

    # Stand in for clamscan with "strace ... clamscan", so the runs traced are
    # exactly Ensign's. Each run writes its own trace.
    traces = _Path(d, "traces")
    traces.mkdir()
    wrapper = _Path(d, "clamscan")
    wrapper.write_text(f'#!/bin/sh\nexec {strace} -f -qq -o "{traces}/t.$$" {clamscan} "$@"\n')
    wrapper.chmod(0o700)
    real_find, real_sandbox = clamd_mod.find_clamscan, clamd_mod.SANDBOX
    clamd_mod.find_clamscan = lambda: (str(wrapper), None)
    clamd_mod.SANDBOX = False   # strace can't trace from inside it; the calls are the same
    limits = ClamdLimits(100 * 2**20, 400 * 2**20, str(db), False, "test")
    try:
        for debug in (False, True):
            fds = [os.open(_Path(d, n), os.O_RDONLY) for n in (*files, "archive.zip")]
            try:
                got = clamd_mod.scan_fds_with_clamscan(fds, limits, max_scantime_ms=0, debug=debug)
            finally:
                for fd in fds:
                    os.close(fd)
            statuses = [got[fd].status for fd in fds]
            assert statuses == [ScanStatus.INFECTED, ScanStatus.CLEAN, ScanStatus.INFECTED,
                                ScanStatus.INFECTED], (debug, [got[fd].raw for fd in fds])
    finally:
        clamd_mod.find_clamscan, clamd_mod.SANDBOX = real_find, real_sandbox

    # stdin, as Ensign uses for files the clamav user can't open (under sudo).
    with open(_Path(d, "eicar"), "rb") as f:
        subprocess.run([str(wrapper), f"--database={db}", f"--tempdir={d}", "--allmatch", "-"],
                       stdin=f, capture_output=True, check=False)

    seen: set[str] = set()
    for trace in glob.glob(f"{traces}/t.*"):
        for line in open(trace, errors="replace"):
            m = CALL.match(line)
            if m:
                seen.add(m.group(1))

assert {"execve", "openat", "read"} <= seen, f"the trace looks wrong: {sorted(seen)}"
missing = sorted(seen - allowed)
assert not missing, (f"clamscan ({platform.machine()}) made system calls the sandbox doesn't allow: "
                     f"{', '.join(missing)}. Every scan would stop. Add them to sandbox.py's list if "
                     f"they're as harmless as the rest (no network, processes, or other programs).")
print(f"{len(seen)} system calls traced, all on the {platform.machine()} list ✓")
print("\nSystem-call list test passed ✓")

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

import ctypes.util  # noqa: E402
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
refused = set(sandbox._REFUSED[sandbox.machine()])
# RAR archives are unpacked by a separate library ClamAV loads if it's
# installed (Arch's clamav has it; Debian and Ubuntu leave it out). Without
# it, clamscan says "OK" for a RAR without looking inside, so the RAR checks
# run only where it is, and say so where it isn't.
rar_support = ctypes.util.find_library("clamunrar_iface") is not None
MARKER_RAR = ROOT / "tests" / "data" / "marker.rar"   # inner/note.txt, with the marker below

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
    scanned = [*files, "archive.zip"]
    expected = [ScanStatus.INFECTED, ScanStatus.CLEAN, ScanStatus.INFECTED, ScanStatus.INFECTED]
    if rar_support:
        _Path(d, "marker.rar").write_bytes(MARKER_RAR.read_bytes())
        scanned.append("marker.rar")
        expected.append(ScanStatus.INFECTED)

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
            fds = [os.open(_Path(d, n), os.O_RDONLY) for n in scanned]
            try:
                got = clamd_mod.scan_fds_with_clamscan(fds, limits, max_scantime_ms=0, debug=debug)
            finally:
                for fd in fds:
                    os.close(fd)
            statuses = [got[fd].status for fd in fds]
            assert statuses == expected, (debug, [got[fd].raw for fd in fds])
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
missing = sorted(seen - allowed - refused)
assert not missing, (f"clamscan ({platform.machine()}) made system calls the sandbox doesn't allow: "
                     f"{', '.join(missing)}. Every scan would stop. Add them to sandbox.py's list if "
                     f"they're as harmless as the rest (no network, processes, or other programs).")
print(f"{len(seen)} system calls traced, all on the {platform.machine()} list ✓")

# The calls the sandbox refuses ("not permitted") are a quiet path: a ClamAV
# that gave up unpacking on the refusal would say "OK" for what it never
# saw. So a RAR, whose library makes one of them, is scanned under the real
# sandbox, and what's inside must be found.
if not rar_support:
    print("RAR check under the sandbox skipped: this ClamAV has no RAR support (libclamunrar)")
elif sandbox.landlock_abi() < 1:
    print("RAR check under the sandbox skipped: no Landlock here, so no sandbox to check")
else:
    with tempfile.TemporaryDirectory() as d:
        db = _Path(d, "db")
        db.mkdir()
        (db / "t.ndb").write_text(f"T.Any:0:*:{b'ensign-syscall-marker'.hex()}\n")
        os.chmod(d, 0o755)
        os.chmod(db, 0o755)
        os.chmod(db / "t.ndb", 0o644)
        fd = os.open(MARKER_RAR, os.O_RDONLY)
        try:
            # As root, clamscan runs as clamav, as in Ensign (the sandbox won't run it as root).
            got = clamd_mod.scan_fds_with_clamscan([fd], ClamdLimits(100 * 2**20, 400 * 2**20, str(db),
                                                                     False, "test"),
                                                   clamd_mod.clamscan_user(), max_scantime_ms=0)
        finally:
            os.close(fd)
        assert got[fd].status == ScanStatus.INFECTED, \
            (f"a RAR scanned under the sandbox didn't show what's inside it ({got[fd].status.value}: "
             f"{got[fd].raw}). If it says OK, ClamAV gave up unpacking when a refused call failed.")
        print("RAR scanned under the sandbox, what's inside found ✓")
print("\nSystem-call list test passed ✓")

"""clamscan under sudo: files the clamav user can't read still get scanned.

Under sudo, Ensign runs clamscan as the clamav user. clamscan reopens each
file by path, so a file clamav may not read (mode 600, owned by someone
else) comes back "Access denied". Ensign then hands those files over
through memory (in-memory files only clamav can read), all of them in one
more clamscan run; a file too large for memory right now goes on stdin,
still as clamav. Checked here, with the real clamscan:

  * a mode-600 file with a test signature in it is found infected;
  * a mode-600 clean file comes back clean, not an error;
  * a readable file in the same batch is scanned normally;
  * every file is reported to on_result exactly once, with its final
    answer (never the interim "Access denied");
  * through memory: one more run for all of them, no stdin, nothing
    written to disk, and no in-memory copy left open;
  * on stdin (no room in memory): clamscan runs with umask 077, so its
    temporary copy of stdin is readable by clamav only, and leaves no copy
    behind.

Needs root, a clamav user and clamscan; skipped (with a note) otherwise.
The signature database is a one-line test signature made here.

    sudo python3 tests/clamscan_sudo_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import os  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import clamd  # noqa: E402
from ensign_scan.clamd import ClamdLimits  # noqa: E402
from ensign_scan.models import ScanStatus  # noqa: E402

if os.geteuid() != 0 or not shutil.which("clamscan"):
    print("clamscan under sudo test skipped: needs root and clamscan")
    raise SystemExit(0)
try:
    clamav = pwd.getpwnam("clamav")
except KeyError:
    print("clamscan under sudo test skipped: no clamav user")
    raise SystemExit(0) from None

# Built from two halves so this file itself never holds the whole pattern.
MARK = b"ENSIGN-SUDO" + b"-TEST-MARKER"

with tempfile.TemporaryDirectory() as d:
    work = Path(d)
    work.chmod(0o755)
    db = work / "db"
    db.mkdir()
    (db / "test.ndb").write_text(f"Ensign.Test.Sudo:0:*:{MARK.hex()}\n")
    for p in (db, db / "test.ndb"):
        p.chmod(0o755 if p.is_dir() else 0o644)

    # Owned by "nobody" (neither root nor clamav), mode 600: clamav can't read them.
    nobody = pwd.getpwnam("nobody")
    files = {
        "private-infected.bin": (b"x" * 5000 + MARK + b"x" * 5000, 0o600),
        "private-clean.bin": (b"y" * 10000, 0o600),
        "readable-infected.bin": (b"z" * 100 + MARK, 0o644),
    }
    fds = {}
    for name, (data, mode) in files.items():
        path = work / name
        path.write_bytes(data)
        os.chown(path, nobody.pw_uid, nobody.pw_gid)
        path.chmod(mode)
        fds[name] = os.open(path, os.O_RDONLY)

    # Watch clamscan's temporary copies of stdin while it runs.
    tmp = work / "tmp"
    tmp.mkdir()
    tmp.chmod(0o1777)
    seen_modes: set[int] = set()
    stop = threading.Event()

    def watch() -> None:
        while not stop.is_set():
            for entry in tmp.iterdir():
                try:
                    seen_modes.add(stat.S_IMODE(entry.lstat().st_mode))
                except OSError:
                    pass
            time.sleep(0.005)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    saved = clamd.clamscan_temp_dir
    clamd.clamscan_temp_dir = lambda: str(tmp)
    reported: list[tuple[int, object]] = []
    # Record how each clamscan is started: the copy of stdin can come and go
    # within a millisecond on a fast machine, too quickly to catch reliably,
    # so the umask it gets is checked at the source.
    real_run = clamd.subprocess.run
    stdin_runs: list[dict] = []

    def recording_run(argv, **kwargs):
        if argv and argv[-1] == "-":
            stdin_runs.append(kwargs)
        return real_run(argv, **kwargs)

    clamd.subprocess.run = recording_run
    real_popen = clamd.subprocess.Popen
    popen_runs: list[list[str]] = []

    def recording_popen(argv, **kwargs):
        popen_runs.append([a for a in argv if a.startswith("/proc/self/fd/")])
        return real_popen(argv, **kwargs)

    clamd.subprocess.Popen = recording_popen
    real_room = clamd.handover_room

    def memfds_open() -> int:
        n = 0
        for fd in os.listdir("/proc/self/fd"):
            try:
                n += os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:ensign")
            except OSError:
                pass
        return n

    def scan(room=None, debug=False):
        reported.clear()
        stdin_runs.clear()
        popen_runs.clear()
        if room is not None:
            clamd.handover_room = lambda: (room, room)
        try:
            limits = ClamdLimits(100, 100, str(db), False, "test")
            return clamd.scan_fds_with_clamscan(
                list(fds.values()), limits, run_as=(clamav.pw_uid, clamav.pw_gid),
                on_result=lambda fd, outcome: reported.append((fd, outcome)), debug=debug)
        finally:
            clamd.handover_room = real_room

    def check(outcomes) -> None:
        by_name = {name: outcomes[fd] for name, fd in fds.items()}
        assert by_name["private-infected.bin"].status is ScanStatus.INFECTED, by_name
        assert by_name["private-infected.bin"].threat_name == "Ensign.Test.Sudo.UNOFFICIAL", by_name
        assert by_name["private-clean.bin"].status is ScanStatus.CLEAN, by_name
        assert by_name["readable-infected.bin"].status is ScanStatus.INFECTED, by_name
        assert sorted(fd for fd, _ in reported) == sorted(fds.values()), "each file reported exactly once"
        assert not any("Access denied" in o.raw for _, o in reported), reported

    try:
        # Through memory: the two private files, together, in one more run.
        outcomes = scan()
        check(outcomes)
        assert stdin_runs == [], f"through memory, not stdin: {stdin_runs}"
        # Each of the two passes (the second over the raw bytes, raw_pass_test).
        assert len(popen_runs) == 4 and len(popen_runs[1]) == 2 and len(popen_runs[3]) == 2, \
            f"one run for the batch, then one for both private files, in each pass: {popen_runs}"
        assert memfds_open() == 0, "every in-memory copy is closed"
        assert not list(tmp.iterdir()), "nothing written to clamscan's temporary folder"
        print("through memory test passed ✓")

        # No room in memory: each goes on stdin, as clamav, with umask 077.
        outcomes = scan(room=0)
        check(outcomes)
        assert len(stdin_runs) == 4, f"expected the two private files to go through stdin, in each pass: {stdin_runs}"
        assert all(kw.get("umask") == 0o077 for kw in stdin_runs), stdin_runs
        # With --clamscan-debug, both ways give the same answers.
        check(scan(debug=True))
        check(scan(room=0, debug=True))
        print("with the debug log test passed ✓")
    finally:
        clamd.clamscan_temp_dir = saved
        clamd.subprocess.run = real_run
        clamd.subprocess.Popen = real_popen
        stop.set()
        watcher.join(5)
        for fd in fds.values():
            os.close(fd)

    # If the watcher did catch a copy, it must not be readable by others.
    assert all(mode & 0o077 == 0 for mode in seen_modes), f"temp copy readable by others: {seen_modes}"
    assert not list(tmp.iterdir()), "clamscan left a temporary copy behind"

print("clamscan under sudo test passed ✓")

"""Files larger than clamd scans.

clamd skips a file past its MaxFileSize or MaxScanSize and still answers
"OK" for it. Ensign 0.4.0 and older stored that as clean, so a large enough
file -- malware padded with junk, a well-known trick (MITRE ATT&CK T1027.001)
-- was never scanned and never reported. Now:

  * files from clamd's limit up are not sent to clamd; they are hashed, then
    scanned by clamscan with the limits off, in batches, through the
    descriptors Ensign opened (/proc/self/fd/N), never reopened by name;
  * a file clamd flags as over a limit (AlertExceedsMax) goes the same way,
    and is not counted as infected;
  * a file ClamAV can't scan at all (over ~2 GiB) is "incomplete": tracked,
    reported, never clean;
  * large files an older Ensign called clean are rescanned once.

Also here: clamd's reply is read for its verdict only, never for the
filename in it ("x: PUA.Harmless FOUND y.exe" can't rename a detection).

Most of this runs anywhere, with a stand-in clamd and clamscan. With
ENSIGN_TEST_CLAMD_SOCKET set (CI), the end runs real ClamAV too:

    ENSIGN_TEST_CLAMD_SOCKET=/run/clamav/clamd.ctl python3 tests/largefiles_test.py

Run as your normal user.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import reports, scanner as scanner_mod  # noqa: E402
from ensign_scan.clamd import (  # noqa: E402
    DEFAULT_LIMITS,
    ClamdClient,
    ClamdLimits,
    ScanOutcome,
    _outcome,
    parse_clamd_config,
    scan_fds_with_clamscan,
)
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def fds_open_under(folder: Path) -> list[str]:
    """Descriptors this process holds on files under `folder`. (Not a plain
    count: SQLite's connection pool opens and keeps its own.)"""
    held = []
    for fd in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            continue
        if target.startswith(f"{folder}/"):
            held.append(target)
    return held


# --- clamd.conf: the limits are read the way clamd reads them ------------------------------
conf = parse_clamd_config(
    "# Example\n"
    "MaxFileSize 25M\n"
    "MaxScanSize   1G   # trailing comment\n"
    "MaxFileSize 300M\n"             # the last one wins, as in clamd
    "PCREMaxFileSize 2000M\n"
    "DatabaseDirectory /var/lib/clamav\n"
    "AlertExceedsMax yes\n",
    "test",
)
assert conf.max_file_size == 300 * 2**20 and conf.max_scan_size == 2**30, conf
assert conf.database_dir == "/var/lib/clamav" and conf.alert_exceeds_max
assert conf.scan_limit == 300 * 2**20, "the smaller of the two limits"
assert parse_clamd_config("MaxFileSize 512\nMaxScanSize 4k", "t").scan_limit == 512, "bytes and K"
assert parse_clamd_config("MaxFileSize 2000M\nMaxScanSize 4000M", "t").scan_limit == 100 * 2**20, \
    "PCREMaxFileSize (default 100M) counts too: regex signatures skip files past it"
# Settings that keep what clamd reads after the scan: reported, never edited.
risky = parse_clamd_config("LeaveTemporaryFiles yes\nLogClean true\nDebug no\n"
                           "# ForceToDisk yes\nExtendedDetectionInfo 1\n", "t")
assert risky.content_risks == ("LeaveTemporaryFiles", "LogClean", "ExtendedDetectionInfo"), risky
assert parse_clamd_config("LogFile /var/log/clamd.log\n", "t").content_risks == (), "defaults are all off"
from types import SimpleNamespace as _NS  # noqa: E402
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    Scanner._read_limits(_NS(clamd=_NS(limits=lambda: risky)))
_said = " ".join(_buf.getvalue().split())
assert "LeaveTemporaryFiles yes" in _said and "LogClean yes" in _said and "Debug" not in _said, _said
assert "credential files included" in _said and "set them to no" in _said, _said
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    Scanner._read_limits(_NS(clamd=_NS(limits=lambda: parse_clamd_config("", "t"))))
assert "keep what clamd reads" not in _buf.getvalue(), "nothing to say when all are off"
print("clamd.conf content-risk check test passed ✓")
unlimited = parse_clamd_config("MaxFileSize 0\nMaxScanSize 0\nPCREMaxFileSize 0", "t")
assert unlimited.scan_limit == 2000 * 2**20, "0 = no setting, but ClamAV's own ceiling still applies"
assert parse_clamd_config("", "t").scan_limit == 100 * 2**20, "missing settings: ClamAV's defaults"
assert parse_clamd_config("MaxFileSize lots", "t").max_file_size == 100 * 2**20, "unparsable: the default"
print("clamd.conf limits test passed ✓")

# --- clamd's reply: the verdict is read from clamd's words, not from the filename --------------
spoof = _outcome("/h/x: PUA.Harmless FOUND y.exe: Win.Trojan.Agent-1 FOUND", "Win.Trojan.Agent-1 FOUND")
assert spoof.status == ScanStatus.INFECTED and spoof.threat_name == "Win.Trojan.Agent-1", spoof
assert _outcome("/h/FOUND.txt: Access denied. ERROR", "Access denied. ERROR").status == ScanStatus.ERROR
assert _outcome("/h/a: Eicar FOUND.txt: OK", "OK").status == ScanStatus.CLEAN
print("clamd reply parsing test passed ✓")

# --- clamscan's output, through a stand-in clamscan --------------------------------------------
# It prints what real clamscan prints, for whichever descriptors it is given.
with tempfile.TemporaryDirectory() as d:
    fake = Path(d, "clamscan")
    fake.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$@" > "$(dirname "$0")/argv"\n'
        'for a in "$@"; do\n'
        '  case "$a" in /proc/self/fd/*)\n'
        '    n=${a#/proc/self/fd/}\n'
        '    [ -e "$a" ] || { echo "$a: No such file or directory ERROR"; continue; }\n'
        '    case "$(head -c 4 "$a")" in\n'
        '      EVIL) echo "$a: Test.Evil FOUND" ;;\n'
        '      HUGE) echo "$a: Heuristics.Limits.Exceeded.MaxFileSize FOUND"; '
        'echo "$a: Virus(es) detected ERROR" ;;\n'
        '      GONE) ;;\n'
        '      *) echo "$a: OK" ;;\n'
        "    esac ;;\n"
        "  esac\n"
        "done\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    files = {}
    for name in ("EVIL", "HUGE", "GONE", "fine"):
        p = Path(d, f"{name}.bin")
        p.write_bytes(name.encode() + b" data")
        files[name] = os.open(p, os.O_RDONLY)
    real_path = os.environ["PATH"]
    os.environ["PATH"] = f"{d}:{real_path}"
    try:
        got = scan_fds_with_clamscan(list(files.values()), DEFAULT_LIMITS)
    finally:
        os.environ["PATH"] = real_path
        for fd in files.values():
            os.close(fd)
    by_name = {name: got[fd] for name, fd in files.items()}
    argv = Path(d, "argv").read_text().splitlines()
    assert "--tempdir=/var/tmp" in argv, f"archives unpack on disk, not in a RAM-backed /tmp: {argv}"
    assert "--pcre-max-filesize=0" in argv and "--max-filesize=0" in argv, argv
    assert by_name["EVIL"].status == ScanStatus.INFECTED and by_name["EVIL"].threat_name == "Test.Evil"
    assert by_name["HUGE"].status == ScanStatus.INCOMPLETE, "a limits alert is 'not scanned', not infected"
    assert by_name["HUGE"].threat_name == "Heuristics.Limits.Exceeded.MaxFileSize"
    assert by_name["GONE"].status == ScanStatus.ERROR, "no answer is an error, never clean"
    assert by_name["fine"].status == ScanStatus.CLEAN and by_name["fine"].raw == "clamscan: OK"
print("clamscan output parsing test passed ✓")

# --- results are read as clamscan reports them, not when the run ends -------------------------
def stand_in_clamscan(d: Path, body: str) -> None:
    script = Path(d, "clamscan")
    script.write_text("#!/bin/sh\n" + body)
    script.chmod(0o755)


with tempfile.TemporaryDirectory() as d:
    # reports each file, then pauses 0.3 s: like clamscan working through big files
    stand_in_clamscan(d, 'for a in "$@"; do case "$a" in /proc/self/fd/*) '
                         'echo "$a: OK"; sleep 0.3 ;; esac; done\n')
    fds = []
    for i in range(4):
        p = Path(d, f"f{i}.bin")
        p.write_bytes(b"x")
        fds.append(os.open(p, os.O_RDONLY))
    seen: list[tuple[int, float]] = []
    real_path = os.environ["PATH"]
    os.environ["PATH"] = f"{d}:{real_path}"
    try:
        t0 = time.monotonic()
        got = scan_fds_with_clamscan(fds, DEFAULT_LIMITS,
                                     on_result=lambda fd, o: seen.append((fd, time.monotonic() - t0)))
        total = time.monotonic() - t0

        # A slow run is never stopped: it's logged while it goes, and when it ends.
        stand_in_clamscan(d, 'for a in "$@"; do case "$a" in /proc/self/fd/*) '
                             'echo "$a: OK"; sleep 0.6 ;; esac; done\n')
        import logging
        from ensign_scan import longrun
        logged: list[str] = []
        catch = logging.Handler()
        catch.emit = lambda record: logged.append(record.getMessage())
        logging.getLogger("ensign_scan.longrun").addHandler(catch)
        real_every, longrun.STILL_RUNNING_EVERY = longrun.STILL_RUNNING_EVERY, 0.5
        try:
            slow = scan_fds_with_clamscan(fds, DEFAULT_LIMITS, label="clamscan of the test files")
        finally:
            longrun.STILL_RUNNING_EVERY = real_every
            logging.getLogger("ensign_scan.longrun").removeHandler(catch)
    finally:
        os.environ["PATH"] = real_path
        for fd in fds:
            os.close(fd)
assert [fd for fd, _ in seen] == fds, f"each file reported once, in order: {seen}"
assert seen[0][1] < total - 0.5, f"the first result arrives while clamscan is still running: {seen}"
# and not one file late: "OK" is final, so it's passed on before clamscan's 0.3 s
# pause and the next file's line
assert seen[0][1] < 0.25, f"an OK is reported at once, not when the next file starts: {seen}"
assert all(o.status == ScanStatus.CLEAN for o in got.values())
assert all(slow[fd].status == ScanStatus.CLEAN for fd in fds), f"a slow run gets its answers: {slow}"
assert any(m.startswith("still running: clamscan of the test files, after") for m in logged), logged
assert any(m.startswith("ran long: clamscan of the test files took") for m in logged), logged
print("streamed clamscan results test passed ✓")

# --- ClamAV's per-file time limit: left alone unless the caller sets it ------------------------
with tempfile.TemporaryDirectory() as d:
    # records its arguments; a file starting with SLOW "runs out of scan time"
    stand_in_clamscan(d, 'printf "%s\\n" "$@" > "$(dirname "$0")/argv"\n'
                         'for a in "$@"; do case "$a" in /proc/self/fd/*) '
                         'case "$(head -c 4 "$a")" in '
                         'SLOW) echo "$a: Heuristics.Limits.Exceeded.MaxScanTime FOUND" ;; '
                         '*) echo "$a: OK" ;; esac ;; esac; done\n')
    slow, quick = Path(d, "slow.bin"), Path(d, "quick.bin")
    slow.write_bytes(b"SLOW data")
    quick.write_bytes(b"fine")
    fds = [os.open(slow, os.O_RDONLY), os.open(quick, os.O_RDONLY)]
    real_path = os.environ["PATH"]
    os.environ["PATH"] = f"{d}:{real_path}"
    try:
        got = scan_fds_with_clamscan(fds, DEFAULT_LIMITS)
        default_argv = Path(d, "argv").read_text().splitlines()
        scan_fds_with_clamscan(fds, DEFAULT_LIMITS, max_scantime_ms=0)
        unlimited_argv = Path(d, "argv").read_text().splitlines()
        scan_fds_with_clamscan(fds, DEFAULT_LIMITS, max_scantime_ms=600_000)
        longer_argv = Path(d, "argv").read_text().splitlines()
        try:
            scan_fds_with_clamscan(fds, DEFAULT_LIMITS, max_scantime_ms=-1)
            raise AssertionError("a negative time limit must be refused")
        except ValueError:
            pass
    finally:
        os.environ["PATH"] = real_path
        for fd in fds:
            os.close(fd)
assert not any(a.startswith("--max-scantime") for a in default_argv), \
    f"by default ClamAV's own time limit is left as it is: {default_argv}"
assert "--max-scantime=0" in unlimited_argv, unlimited_argv
assert "--max-files=0" in default_argv, "every file inside an archive is scanned"
assert "--allmatch" in default_argv, "every signature, not only the first"
assert "--max-recursion=100" in default_argv, "archives in archives, as deep as ClamAV allows"
assert "--max-scantime=600000" in longer_argv, longer_argv
assert got[fds[0]].status == ScanStatus.INCOMPLETE, "running out of scan time is 'not fully scanned', never clean"
assert got[fds[0]].threat_name == "Heuristics.Limits.Exceeded.MaxScanTime", got[fds[0]]
assert got[fds[1]].status == ScanStatus.CLEAN
print("clamscan time limit test passed ✓")

# --- --allmatch: several FOUND lines for one file, settled once it moves on ----------------------
with tempfile.TemporaryDirectory() as d:
    stand_in_clamscan(d, 'n=0; for a in "$@"; do case "$a" in /proc/self/fd/*) n=$((n+1)); '
                         'if [ $n = 1 ]; then echo "$a: Sig.A FOUND"; echo "$a: Sig.B FOUND"; '
                         'else echo "$a: OK"; fi ;; esac; done\n')
    two, ok = Path(d, "two.bin"), Path(d, "ok.bin")
    two.write_bytes(b"two")
    ok.write_bytes(b"fine")
    fds = [os.open(two, os.O_RDONLY), os.open(ok, os.O_RDONLY)]
    told: list[tuple[int, object]] = []
    real_path = os.environ["PATH"]
    os.environ["PATH"] = f"{d}:{real_path}"
    try:
        got = scan_fds_with_clamscan(fds, DEFAULT_LIMITS, on_result=lambda fd, o: told.append((fd, o)))
    finally:
        os.environ["PATH"] = real_path
        for fd in fds:
            os.close(fd)
first = got[fds[0]]
assert first.status == ScanStatus.INFECTED and first.threat_name == "Sig.A", first
assert first.also == (("Sig.B", "clamav"),), f"both signatures: {first}"
assert [fd for fd, _o in told] == fds, f"each file reported once, its hit after every line: {told}"
assert told[0][1].also == (("Sig.B", "clamav"),), "the streamed result has every signature too"
print("clamscan --allmatch test passed ✓")


# --- the scanner: large files go to clamscan, in batches, and are never "clean" by default -------
class FakeClamd:
    """clamd with a 1 KiB limit. Like the real one, it says OK for anything
    it is sent -- so if a large file reached it, the test would see "clean"."""
    def __init__(self):
        self.sent: list[str] = []

    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27455

    def max_threads(self):
        return 2

    def limits(self):
        return ClamdLimits(1024, 0, None, False, "test")

    def scan_fd(self, fd, label=""):
        self.sent.append(os.path.basename(label))
        if "archive" in label:  # AlertExceedsMax: an archive that unpacks past MaxScanSize
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Heuristics.Limits.Exceeded.MaxScanSize FOUND",
                               "Heuristics.Limits.Exceeded.MaxScanSize")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


batches: list[list[int]] = []
scan_times: list[int | None] = []  # the per-file time limit each run was given


def fake_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None):
    """Reads each file through the descriptor it was given -- the one Ensign
    opened -- the way the real clamscan does through /proc/self/fd/N."""
    batches.append(list(fds))
    scan_times.append(max_scantime_ms)
    out = {}
    for fd in fds:
        os.fstat(fd)  # still open: raises if Ensign closed it too early
        data = os.pread(fd, 1 << 20, 0)
        if b"EVIL" in data:
            out[fd] = ScanOutcome(ScanStatus.INFECTED, "clamscan: Test.Evil FOUND", "Test.Evil")
        elif len(data) > 10_000:
            out[fd] = ScanOutcome(ScanStatus.INCOMPLETE, "clamscan: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
                                  "Heuristics.Limits.Exceeded.MaxFileSize")
        else:
            out[fd] = ScanOutcome(ScanStatus.CLEAN, "clamscan: OK")
    return out


real = (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available,
        scanner_mod.clamscan_user, scanner_mod._CLAMSCAN_BATCH)
scanner_mod.scan_fds_with_clamscan = fake_clamscan
scanner_mod.clamscan_cli_available = lambda: True
scanner_mod.clamscan_user = lambda: None
scanner_mod._CLAMSCAN_BATCH = 2
try:
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d, "tree")
        tree.mkdir()
        (tree / "small.txt").write_bytes(b"small and clean")
        (tree / "big-evil.bin").write_bytes(b"\0" * 2000 + b"EVIL" + b"\0" * 2000)  # padded past the limit
        (tree / "big-clean.bin").write_bytes(b"A" * 4096)
        (tree / "huge.img").write_bytes(b"B" * 20_000)
        (tree / "archive.zip").write_bytes(b"PK small, but unpacks past the limit")
        Path(d, "data").mkdir()
        config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                        max_workers=2)
        clamd = FakeClamd()
        scanner = Scanner(config, clamd=clamd)
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            scanner.scan_tree(tree)
        out = buf.getvalue()

        with Session(scanner.engine) as session:
            rows = {Path(r.filepath).name: (r.scan_status, r.scan_result, r.threat_name)
                    for r in session.query(FileRecord)}
        assert set(clamd.sent) == {"small.txt", "archive.zip"}, \
            f"files past clamd's limit must not be sent to it: {clamd.sent}"
        assert rows["small.txt"][0] == "clean"
        assert rows["big-evil.bin"][:2] == ("infected", "clamscan: Test.Evil FOUND"), rows["big-evil.bin"]
        assert rows["big-clean.bin"][:2] == ("clean", "clamscan: OK"), rows["big-clean.bin"]
        assert rows["huge.img"][0] == "incomplete", rows["huge.img"]
        assert rows["archive.zip"][0] == "clean" and rows["archive.zip"][1].startswith("clamscan:"), \
            f"clamd's limits alert is rescanned by clamscan, not counted as infected: {rows['archive.zip']}"
        assert sum(len(b) for b in batches) == 4 and all(len(b) <= 2 for b in batches), batches
        assert fds_open_under(tree) == [], f"queued descriptors left open: {fds_open_under(tree)}"
        assert "queued for clamscan" in out and "Scanning 2 large file(s)" in out, out
        assert scan_times and all(t == 0 for t in scan_times), \
            f"every clamscan run is given no per-file time limit: {scan_times}"
        print("large-file routing test passed ✓")

        # --- reported as not fully scanned, with the disclaimer --------------------------------
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            summary = reports.scan_summary(scanner.engine)
            reports.incomplete_report(scanner.engine)
        text = " ".join(buf.getvalue().split())
        assert summary["incomplete"] == 1 and "Not fully scanned: 1" in text, text
        assert "NOT FULLY SCANNED (1 files)" in text and "huge.img" in text, text
        assert "does not call them clean" in text and "no ClamAV tool can scan" in text, text
        print("not-fully-scanned report test passed ✓")

        # --- unchanged next run: nothing rehashed, nothing rescanned ---------------------------
        batches.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.unchanged == 5 and not batches, (stats, batches)
        print("unchanged large files test passed ✓")

        # --- upgrading from 0.4.0: a large file clamd "passed" is rescanned once --------------------
        db = sqlite3.connect(f"{d}/data/system.db")
        db.execute("UPDATE files SET scan_result = ? WHERE filename = 'big-clean.bin'",
                   (f"{tree}/big-clean.bin: OK",))
        db.commit()
        db.close()
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 1 and sum(len(b) for b in batches) == 1, (stats, batches)
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 0, "rescanned once, not every run"
        print("0.4.0 upgrade recheck test passed ✓")

        # --- cut off by ClamAV's two-minute limit by an older Ensign: scanned again, once ---------
        db = sqlite3.connect(f"{d}/data/system.db")
        db.execute("UPDATE files SET scan_status = 'incomplete', threat_name = ?, scan_result = ? "
                   "WHERE filename = 'big-clean.bin'",
                   ("Heuristics.Limits.Exceeded.MaxScanTime",
                    "clamscan: Heuristics.Limits.Exceeded.MaxScanTime FOUND"))
        db.commit()
        db.close()
        batches.clear()
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        with Session(scanner.engine) as session:
            row = session.query(FileRecord).filter(FileRecord.filename == "big-clean.bin").one()
            assert stats.big_recheck == 1 and sum(len(b) for b in batches) == 1, (stats, batches)
            assert (row.scan_status, row.scan_result, row.threat_name) == ("clean", "clamscan: OK", None), \
                (row.scan_status, row.scan_result, row.threat_name)
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 0, "scanned again once, not every run"
        # ...and left alone while clamscan can't be run: there is nothing to retry it with
        db = sqlite3.connect(f"{d}/data/system.db")
        db.execute("UPDATE files SET scan_status = 'incomplete', threat_name = ?, scan_result = ? "
                   "WHERE filename = 'big-clean.bin'",
                   ("Heuristics.Limits.Exceeded.MaxScanTime",
                    "clamscan: Heuristics.Limits.Exceeded.MaxScanTime FOUND"))
        db.commit()
        db.close()
        scanner_mod.clamscan_cli_available = lambda: False
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 0, "not retried while clamscan is missing"
        scanner_mod.clamscan_cli_available = lambda: True
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 1, stats
        print("scan-time limit recheck test passed ✓")

        # --- no clamscan: not fully scanned (never clean), retried once clamscan is there -----------
        (tree / "big-new.bin").write_bytes(b"C" * 4096)
        scanner_mod.clamscan_cli_available = lambda: False
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            scanner.scan_tree(tree)
        with Session(scanner.engine) as session:
            row = session.query(FileRecord).filter(FileRecord.filename == "big-new.bin").one()
            assert row.scan_status == "incomplete" and row.scan_result.startswith("not scanned:"), \
                (row.scan_status, row.scan_result)
        assert "isn't installed" in buf.getvalue()
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        assert stats.big_recheck == 0, "not retried while clamscan is still missing"
        scanner_mod.clamscan_cli_available = lambda: True
        with contextlib.redirect_stdout(io.StringIO()):
            stats = scanner.scan_tree(tree)
        with Session(scanner.engine) as session:
            row = session.query(FileRecord).filter(FileRecord.filename == "big-new.bin").one()
            assert stats.big_recheck == 1 and row.scan_status == "clean", (stats, row.scan_status)
        print("missing-clamscan test passed ✓")

        # --- the progress line: a queued file counts when clamscan finishes it, and the
        #     line only closes after the last clamscan -- not when the files are queued.
        events: list[tuple[str, float, str | None]] = []

        class RecordingProgress:
            def __init__(self, label, total, workers, **kw):
                self.total = total

            def __enter__(self):
                return self

            def advance(self, status):
                events.append(("advance", time.monotonic(), status))

            def __exit__(self, *exc):
                events.append(("closed", time.monotonic(), None))

        batch_ends: list[float] = []

        def slow_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None):
            time.sleep(0.4)
            out = fake_clamscan(fds, limits, run_as)
            batch_ends.append(time.monotonic())
            return out

        real_progress = scanner_mod.RunProgress
        scanner_mod.RunProgress = RecordingProgress
        scanner_mod.scan_fds_with_clamscan = slow_clamscan
        try:
            tree2 = Path(d, "tree2")
            tree2.mkdir()
            for i in range(3):
                (tree2 / f"small{i}.txt").write_bytes(b"small")
                (tree2 / f"big{i}.bin").write_bytes(b"B" * 4096)
            with contextlib.redirect_stdout(io.StringIO()):
                scanner.scan_tree(tree2)
        finally:
            scanner_mod.RunProgress = real_progress
            scanner_mod.scan_fds_with_clamscan = fake_clamscan
        advances = [e for e in events if e[0] == "advance"]
        closed = [e[1] for e in events if e[0] == "closed"]
        assert len(advances) == 6, f"every file counted exactly once: {advances}"
        assert "queued" not in {e[2] for e in advances}, "queued is not finished"
        assert closed and batch_ends and closed[-1] >= max(batch_ends), \
            "the progress line closes only after the last clamscan"
        assert sum(1 for e in advances if e[1] >= min(batch_ends)) >= 3, \
            "the big files are counted as their clamscan results come in"
        print("progress waits for clamscan test passed ✓")

        # --- with a clamscan that reports as it goes, each big file is printed and counted
        #     straight away, not when its whole batch ends
        def streaming_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None):
            out = {}
            for fd in fds:
                time.sleep(0.3)
                out[fd] = ScanOutcome(ScanStatus.CLEAN, "clamscan: OK")
                on_result(fd, out[fd])
            batch_ends.append(time.monotonic())
            return out

        events.clear()
        batch_ends.clear()
        scanner_mod.RunProgress = RecordingProgress
        scanner_mod.scan_fds_with_clamscan = streaming_clamscan
        real_batch = scanner_mod._CLAMSCAN_BATCH
        scanner_mod._CLAMSCAN_BATCH = 3
        try:
            tree3 = Path(d, "tree3")
            tree3.mkdir()
            for i in range(3):
                (tree3 / f"big{i}.bin").write_bytes(b"C" * 4096)
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                scanner.scan_tree(tree3)
        finally:
            scanner_mod.RunProgress = real_progress
            scanner_mod.scan_fds_with_clamscan = fake_clamscan
            scanner_mod._CLAMSCAN_BATCH = real_batch
        times = [e[1] for e in events if e[0] == "advance"]
        assert len(times) == 3, events
        assert times[0] < batch_ends[-1] - 0.4, \
            f"the first big file is counted before its batch ends: {times} vs {batch_ends}"
        printed = buf.getvalue()
        assert all(f"big{i}.bin" in printed for i in range(3)), printed
        print("big files reported one by one test passed ✓")

        # --- a batch also closes once it holds enough bytes, not just enough files:
        #     scan time follows size. 10,000-byte limit, 4 KiB files: 3 then 2.
        real_bytes = scanner_mod._CLAMSCAN_BATCH_BYTES
        real_batch = scanner_mod._CLAMSCAN_BATCH
        scanner_mod._CLAMSCAN_BATCH, scanner_mod._CLAMSCAN_BATCH_BYTES = 100, 10_000
        batches.clear()
        try:
            tree4 = Path(d, "tree4")
            tree4.mkdir()
            for i in range(5):
                (tree4 / f"big{i}.bin").write_bytes(b"D" * 4096)
            with contextlib.redirect_stdout(io.StringIO()):
                scanner.scan_tree(tree4)
        finally:
            scanner_mod._CLAMSCAN_BATCH, scanner_mod._CLAMSCAN_BATCH_BYTES = real_batch, real_bytes
        assert sorted(len(b) for b in batches) == [2, 3], f"closed at 12 KiB, then the rest: {batches}"
        assert scanner._oversized == [] and scanner._oversized_bytes == 0
        print("batch byte limit test passed ✓")

        # --- a file past ClamAV's ~2 GiB ceiling counts as 2 GiB towards a batch: clamscan
        #     refuses it without reading it. Five 8 GiB files: 4 x 2 GiB fills the 8 GiB batch,
        #     then 1 -- not five batches of one, each a whole signature load for "too big".
        batches.clear()
        eight_gib = 8 * 2**30
        items = []
        for i in range(5):
            p = Path(d, f"huge{i}.img")
            p.write_bytes(b"H")
            real_st = p.stat()
            big_st = os.stat_result((real_st.st_mode, real_st.st_ino, real_st.st_dev, real_st.st_nlink,
                                     real_st.st_uid, real_st.st_gid, eight_gib, real_st.st_atime,
                                     real_st.st_mtime, real_st.st_ctime))
            items.append(scanner_mod._Oversized(p, big_st, os.open(p, os.O_RDONLY), "digest"))
        real_batch = scanner_mod._CLAMSCAN_BATCH
        scanner_mod._CLAMSCAN_BATCH = 100  # so only bytes can close a batch here
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                for item in items:
                    scanner._queue_oversized(item)
                scanner.scan_oversized()
        finally:
            scanner_mod._CLAMSCAN_BATCH = real_batch
        assert sorted(len(b) for b in batches) == [1, 4], \
            f"huge files share batches, counted at what clamscan reads: {batches}"
        assert scanner_mod._scan_cost(eight_gib) == 2**31 and scanner_mod._scan_cost(4096) == 4096
        print("huge files share batches test passed ✓")
finally:
    (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available,
     scanner_mod.clamscan_user, scanner_mod._CLAMSCAN_BATCH) = real

# --- clamscans side by side, as many as free memory allows ------------------------------------
GiB = 2**30


def run_pool(limit: int, per_copy: int, memory, batches: int = 6, work: float = 0.3,
             fail: bool = False, percent: int = 25, cpu_allows=None):
    """Run `batches` fake batches through a pool with free memory reported as
    `memory` (a (MemAvailable, MemTotal) pair, or None). Returns the pool and
    the most batches seen waiting or running at any submit."""
    real_memory = scanner_mod.memory_available
    scanner_mod.memory_available = lambda: memory

    def run_batch(batch, running):
        time.sleep(work)
        if fail:
            raise RuntimeError("clamscan exploded")

    pool = scanner_mod._ClamscanPool(limit, per_copy, run_batch, percent, cpu_allows)
    most_pending = 0
    try:
        for _ in range(batches):
            pool.submit([])
            most_pending = max(most_pending, pool._pending)
        pool.wait()
    finally:
        scanner_mod.memory_available = real_memory
    return pool, most_pending


pool, _ = run_pool(3, 1 * GiB, (20 * GiB, 32 * GiB))
assert pool.peak == 3, f"plenty of memory: up to the limit at once, got {pool.peak}"
pool, _ = run_pool(3, 1 * GiB, (int(2.5 * GiB), 8 * GiB))
assert pool.peak == 1, "2.5 GiB free minus the 2 GiB reserve can't fit another 1 GiB copy: one at a time"
pool, _ = run_pool(3, 1 * GiB, None)
assert pool.peak == 1, "free memory unknown: one at a time"
# A clamscan still loading its signatures hasn't used its memory yet, so
# free memory doesn't show it: each counts as using its share already.
# 5 GiB free, 2 GiB reserve, 1 GiB each: the 1st always starts, then 2nd
# (5-1-2 = 2 left) and 3rd (5-2-2 = 1 left), but not a 4th (5-3-2 = 0).
pool, _ = run_pool(4, 1 * GiB, (5 * GiB, 16 * GiB))
assert pool.peak == 3, f"starting clamscans count against free memory, got {pool.peak}"
print("clamscan memory gating test passed ✓")

# The fixed budget: however much is free, all clamscans together stay within
# clamscan_memory_percent of total RAM. 32 GiB machine, nearly all free,
# 1.5 GiB each: 25% = 8 GiB = 5 copies (a 6th would be 9 GiB).
copy = 3 * GiB // 2
pool, _ = run_pool(8, copy, (30 * GiB, 32 * GiB), batches=10)
assert pool.peak == 5, f"25% of 32 GiB fits 5 copies of 1.5 GiB, got {pool.peak}"
pool, _ = run_pool(8, copy, (30 * GiB, 32 * GiB), batches=10, percent=50)
assert pool.peak == 8, f"50% (16 GiB) fits 10, so the count limit of 8 decides, got {pool.peak}"
pool, _ = run_pool(4, 3 * GiB, (7 * GiB, 8 * GiB))
assert pool.peak == 1, "one copy is bigger than the whole 2 GiB budget: still one runs, never more"
with contextlib.redirect_stdout(io.StringIO()) as buf:
    assert Config._from_dict({"clamscan_memory_percent": 95}, "t").clamscan_memory_percent == 75
    assert Config._from_dict({"clamscan_memory_percent": 1}, "t").clamscan_memory_percent == 5
assert "outside 5-75" in buf.getvalue(), buf.getvalue()
assert Config._from_dict({"clamscan_memory_percent": 40}, "t").clamscan_memory_percent == 40
print("clamscan memory budget test passed ✓")

# The CPU budget is shared: a clamscan starts only if it, those running and
# the scan workers busy right now fit within cpu_share. With 6 workers busy
# and a budget of 8, at most 2 at once; with no workers busy, all 8.
busy = {"workers": 6}
pool, _ = run_pool(8, GiB, (60 * GiB, 64 * GiB), batches=10, work=0.2,
                   cpu_allows=lambda running: running + busy["workers"] + 1 <= 8)
assert pool.peak == 2, f"6 busy workers leave room for 2 in a budget of 8, got {pool.peak}"
busy["workers"] = 0
pool, _ = run_pool(8, GiB, (60 * GiB, 64 * GiB), batches=10, work=0.2,
                   cpu_allows=lambda running: running + busy["workers"] + 1 <= 8)
assert pool.peak == 8, pool.peak
busy["workers"] = 8
pool, _ = run_pool(8, GiB, (60 * GiB, 64 * GiB), batches=4, work=0.05,
                   cpu_allows=lambda running: running + busy["workers"] + 1 <= 8)
assert pool.peak == 1, "budget full of workers: still one clamscan, so large files get scanned"
with contextlib.redirect_stdout(io.StringIO()) as buf:
    assert Config._from_dict({"cpu_share": 150}, "t").cpu_share == 100
    assert Config._from_dict({"cpu_share": 0}, "t").cpu_share == 10
assert "outside 10-100" in buf.getvalue()
print("CPU budget test passed ✓")

# The workers never wait for clamscan itself -- only when batches pile up:
# at most limit + 1 waiting or running, so queued open files stay bounded.
pool, most_pending = run_pool(1, 1 * GiB, None, batches=6, work=0.2)
assert most_pending <= 2, f"batches waiting or running must stay at limit + 1, saw {most_pending}"
pool, most_pending = run_pool(3, 1 * GiB, (20 * GiB, 32 * GiB), batches=10, work=0.2)
assert most_pending <= 4, most_pending
print("clamscan queue bound test passed ✓")

# A batch that fails doesn't stop the others or hang the wait.
with contextlib.redirect_stderr(io.StringIO()):  # the failure is logged; expected here
    pool, _ = run_pool(2, 1 * GiB, (20 * GiB, 32 * GiB), batches=4, work=0.05, fail=True)
assert pool._pending == 0 and not pool._started
print("failing clamscan batch test passed ✓")

# Descriptors are closed exactly once. If recording a result fails, a second
# close would hit whatever the kernel handed that number to next -- here a
# stand-in for the database file -- so it must still be open afterwards.
with tempfile.TemporaryDirectory() as d:
    held = {}

    class Recorder:
        _advance = None  # no progress line here

        def _clamscan_outcomes(self, batch, total, on_result=None):
            return {i.fd: ScanOutcome(ScanStatus.CLEAN, "clamscan: OK") for i in batch}

        def _finish(self, path, st, digest, outcome, real_path=None, mismatch=None, checked=False, kind=None):
            held.setdefault("db", os.open(Path(d, "database.db"), os.O_RDWR | os.O_CREAT))
            held.setdefault("recorded", []).append(path.name)
            if path.name == "a.bin":
                raise RuntimeError("unexpected failure while recording")

    items = []
    for name in ("a.bin", "b.bin"):
        p = Path(d, name)
        p.write_bytes(b"x")
        items.append(scanner_mod._Oversized(p, p.stat(), os.open(p, os.O_RDONLY), "digest"))
    rec = Recorder()
    pool = scanner_mod._ClamscanPool(1, GiB, lambda b, r: Scanner._clamscan_batch(rec, b, r))
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        pool.submit(items)
        pool.wait()
    os.fstat(held["db"])  # raises if the reused descriptor number was closed again
    os.close(held["db"])
    assert held["recorded"] == ["a.bin", "b.bin"], "one failure must not drop the rest of the batch"
    assert all(item.fd == -1 for item in items)
print("descriptors closed once test passed ✓")

# A scan worker isn't held up by a running clamscan: with one slow batch
# running, a second submit returns at once.
release = threading.Event()
pool = scanner_mod._ClamscanPool(1, GiB, lambda batch, running: release.wait(5))
pool.submit([])
t0 = time.monotonic()
pool.submit([])  # waits behind the first, but the caller doesn't
assert time.monotonic() - t0 < 0.5, "submit must not wait for clamscan to finish"
release.set()
pool.wait()
print("non-blocking workers test passed ✓")


# --- the setting itself ---------------------------------------------------------------------
assert Config._from_dict({"max_clamscans": 3}, "t").max_clamscans == 3
print("max_clamscans setting test passed ✓")

# --- a worker waiting for room in the clamscan queue doesn't count as using CPU ---------------
# 8 CPU threads at cpu_share 50% = a budget of 4; 4 workers; up to 3 clamscans. The workers
# fill the queue and wait. If waiting workers still counted as busy, they'd hold the whole
# budget and only the one guaranteed clamscan could run: 20 batches of 0.5 s one at a time
# is 10 s. With them not counted, up to 3 run at once: about 3.5 s.
real = (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available,
        scanner_mod.clamscan_user, scanner_mod._CLAMSCAN_BATCH, scanner_mod.memory_available)
real_cpu_count = os.cpu_count


def half_second_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None):
    time.sleep(0.5)
    return {fd: ScanOutcome(ScanStatus.CLEAN, "clamscan: OK") for fd in fds}


try:
    scanner_mod.scan_fds_with_clamscan = half_second_clamscan
    scanner_mod.clamscan_cli_available = lambda: True
    scanner_mod.clamscan_user = lambda: None
    scanner_mod._CLAMSCAN_BATCH = 2
    scanner_mod.memory_available = lambda: (60 * GiB, 64 * GiB)
    os.cpu_count = lambda: 8
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d, "t")
        tree.mkdir()
        for i in range(40):
            (tree / f"big{i}.bin").write_bytes(b"x" * 4096)
        config = Config(db_url=f"sqlite:///{d}/s.db", log_file=Path(d, "e.txt"),
                        max_workers=4, max_clamscans=3)
        s = Scanner(config, clamd=FakeClamd())
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            s.scan_tree(tree)
        took = time.monotonic() - t0
finally:
    (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available,
     scanner_mod.clamscan_user, scanner_mod._CLAMSCAN_BATCH, scanner_mod.memory_available) = real
    os.cpu_count = real_cpu_count
assert s._busy_workers == 0, "every worker counted back out"
assert took < 0.7 * 20 * 0.5, f"waiting workers must not hold the CPU budget: took {took:.1f}s of a 10s one-at-a-time run"
print("waiting workers free the CPU budget test passed ✓")


# --- advice to raise clamd's MaxThreads, only when the CPU could take more ------------------------
class ThreadsClamd(FakeClamd):
    def __init__(self, max_threads):
        super().__init__()
        self._max = max_threads

    def max_threads(self):
        return self._max


real_cpu_count = os.cpu_count
try:
    with tempfile.TemporaryDirectory() as d:
        def hint(clamd_threads, cpus, **cfg):
            os.cpu_count = lambda: cpus
            config = Config(db_url=f"sqlite:///{d}/w.db", log_file=Path(d, "e.txt"), **cfg)
            s = Scanner(config, clamd=ThreadsClamd(clamd_threads))
            return s.workers, s.thread_hint()
        # cpu_share 50 (the default): the workers may fill half the CPU threads.
        workers, tip = hint(7, 12)
        assert workers == 5 and "MaxThreads 7 limits Ensign to 5" in tip and "MaxThreads 8" in tip \
            and "would allow 6" in tip and "50% of 12 CPU threads" in tip, tip
        workers, tip = hint(7, 16)
        assert "MaxThreads 10" in tip and "would allow 8" in tip, tip
        workers, tip = hint(7, 32)
        assert "MaxThreads 14" in tip and "would allow 12" in tip, f"capped at 12 workers: {tip}"
        assert hint(7, 8)[1] is None, "half of 8 is 4, below the current 5 workers: nothing to suggest"
        assert hint(7, 6)[1] is None
        assert hint(10, 16)[1] is None, "already at half of 16"
        # cpu_share 100: the whole machine
        workers, tip = hint(7, 12, cpu_share=100)
        assert "MaxThreads 14" in tip and "would allow 12" in tip, tip
        # and the worker count itself follows cpu_share, not just the tip
        assert hint(12, 16)[0] == 8, "MaxThreads 12 allows 10, but half of 16 threads is 8"
        assert hint(12, 16, cpu_share=100)[0] == 10
        assert hint(12, 2)[0] == 1, "never below 1"
        # the scanner's own check: 16 threads at 50% = 8; 6 workers busy
        os.cpu_count = lambda: 16
        s = Scanner(Config(db_url=f"sqlite:///{d}/w.db", log_file=Path(d, "e.txt")),
                    clamd=ThreadsClamd(12))
        s._busy_workers = 6
        assert s.cpu_budget() == 8
        assert s._cpu_allows_clamscan(1) and not s._cpu_allows_clamscan(2), \
            "1 running + 6 busy workers + 1 more = 8 fits; a 3rd would not"
        assert hint(14, 32)[1] is None, "already at Ensign's maximum"
        assert hint(None, 32)[1] is None, "clamd didn't say: no advice"
        assert hint(7, 32, max_workers=3)[1] is None, "workers set by hand: no advice"
finally:
    os.cpu_count = real_cpu_count
print("MaxThreads advice test passed ✓")

# --- real ClamAV (CI) --------------------------------------------------------------------------
socket_path = os.environ.get("ENSIGN_TEST_CLAMD_SOCKET")
if not socket_path or not shutil.which("clamscan"):
    print("\nAll large-file tests passed ✓ (real-ClamAV tests skipped: set ENSIGN_TEST_CLAMD_SOCKET, "
          "and install clamscan)")
    raise SystemExit(0)

limits = ClamdClient(socket_path).limits()
assert limits.source != "test" and limits.scan_limit > 0, limits
with tempfile.TemporaryDirectory() as d:
    padded = Path(d, "padded.bin")
    padded.write_bytes(EICAR + b"\0" * 8192)        # the hash signature can't match; the body one does
    huge = Path(d, "huge.img")
    with open(huge, "wb") as fh:                      # sparse: no disk used, but past ClamAV's ceiling
        fh.write(EICAR)
        fh.truncate(2049 * 2**20)
    clean = Path(d, "clean.bin")
    clean.write_bytes(b"nothing here " * 1000)
    regex = Path(d, "regex-past-100m.bin")      # only a regex (PCRE) signature matches this
    with open(regex, "wb") as fh:
        fh.write(b"ENSIGN-PCRE" + b"-TEST-MARKER")
        fh.truncate(150 * 2**20)
    # Archives: EICAR 18 archives deep (one past ClamAV's default depth of 17),
    # and after 12,000 files in one archive (its default count is 10,000).
    import zipfile
    deep = Path(d, "deep-0.txt")
    deep.write_bytes(EICAR)
    for level in range(1, 19):
        inner, deep = deep, Path(d, f"deep-{level}.zip")
        with zipfile.ZipFile(deep, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(inner, inner.name)
    many = Path(d, "many.zip")
    with zipfile.ZipFile(many, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(12000):
            z.writestr(f"f{i}.txt", f"clean {i}")
        z.writestr("last.txt", EICAR)
    fds = [os.open(p, os.O_RDONLY) for p in (padded, huge, clean, regex, deep, many)]
    try:
        got = scan_fds_with_clamscan(fds, limits)
    finally:
        for fd in fds:
            os.close(fd)
    padded_r, huge_r, clean_r, regex_r, deep_r, many_r = (got[fd] for fd in fds)
    assert deep_r.status == ScanStatus.INFECTED and "EICAR" in deep_r.threat_name.upper(), \
        f"archives nested past ClamAV's default depth are still unpacked: {deep_r}"
    assert many_r.status == ScanStatus.INFECTED and "EICAR" in many_r.threat_name.upper(), \
        f"every file in an archive is scanned, past ClamAV's default count: {many_r}"
    assert regex_r.status == ScanStatus.INFECTED and "PCRE" in regex_r.threat_name, \
        f"regex signatures must apply past PCREMaxFileSize too: {regex_r}"
    assert padded_r.status == ScanStatus.INFECTED and "EICAR" in padded_r.threat_name.upper(), padded_r
    assert huge_r.status == ScanStatus.INCOMPLETE, f"ClamAV can't scan past ~2 GiB: {huge_r}"
    assert huge_r.threat_name == "Heuristics.Limits.Exceeded.MaxFileSize", huge_r
    assert clean_r.status == ScanStatus.CLEAN, clean_r
    print("real clamscan test passed ✓")

    # End to end with the real clamd: EICAR padded past clamd's own limit.
    tree = Path(d, "tree")
    tree.mkdir()
    with open(tree / "padded-past-clamd.bin", "wb") as fh:
        fh.write(EICAR)
        fh.truncate(limits.scan_limit + 4096)
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    clamd_socket=socket_path, max_workers=2)
    live = Scanner(config)
    with contextlib.redirect_stdout(io.StringIO()):
        live.scan_tree(tree)
    with Session(live.engine) as session:
        row = session.query(FileRecord).one()
    assert row.scan_status == "infected" and row.scan_result.startswith("clamscan:"), \
        (row.scan_status, row.scan_result)
    print("real clamd + clamscan end-to-end test passed ✓")

print("\nAll large-file tests passed ✓")

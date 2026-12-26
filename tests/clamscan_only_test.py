"""Every verdict from clamscan, with every one of ClamAV's limits lifted.

Past most of its limits, ClamAV skips part of a file and still says "OK",
even with AlertExceedsMax: HTML, scripts, regular-expression signatures,
disk partitions, embedded programs. Those limits can only be lifted on
clamscan's command line, so clamd is never asked for a verdict. Checked
here:

  * clamscan is found only in the system's own folders, never through
    your PATH, and only if root alone can change it;
  * its signature folder must be one only root and clamav can change;
  * without a usable clamscan or signature folder, nothing is scanned;
  * if clamscan dies part-way through a batch, the file it was on is an
    error and the rest are scanned again, each reported once;
  * the one-time upgrade sends every older verdict to be scanned again,
    leaving the sweep's own results alone;
  * with the real clamscan: files past the HTML, script and
    regular-expression limits, which ClamAV's defaults pass as "OK", are
    found.

    python3 tests/clamscan_only_test.py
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
import subprocess  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import clamd as clamd_mod, trust as trust_mod  # noqa: E402

# The stand-ins below are shell scripts, which the sandbox's list of system
# calls (clamscan's own) isn't meant for. The real-clamscan part at the end
# runs in the sandbox, as Ensign does.
clamd_mod.SANDBOX = False
from ensign_scan import scanner as scanner_mod  # noqa: E402
from ensign_scan.clamd import DEFAULT_LIMITS, ClamdLimits  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import ClamscanMissing, Scanner  # noqa: E402


def flat(text: str) -> str:
    return " ".join(text.split())


# --- clamscan is found in the system's folders only, never through your PATH ------------------
with tempfile.TemporaryDirectory() as d:
    planted = Path(d, "clamscan")
    planted.write_text("#!/bin/sh\nfor a; do echo \"$a: OK\"; done\n")
    planted.chmod(0o755)
    real_path = os.environ["PATH"]
    os.environ["PATH"] = f"{d}:{real_path}"
    try:
        found, why = clamd_mod.find_clamscan()
    finally:
        os.environ["PATH"] = real_path
    assert found != str(planted), "a clamscan earlier in your PATH is never used"
    if shutil.which("clamscan", path=trust_mod.SYSTEM_PATH):
        assert found and found.startswith("/") and why is None, (found, why)
    # Even in a system folder, it must be a file only root can change.
    real_system = trust_mod.SYSTEM_PATH
    trust_mod.SYSTEM_PATH = d
    try:
        found, why = clamd_mod.find_clamscan()
    finally:
        trust_mod.SYSTEM_PATH = real_system
    if os.geteuid() != 0:
        assert found is None and "besides root" in why, (found, why)
    trust_mod.SYSTEM_PATH = "/nonexistent"
    try:
        found, why = clamd_mod.find_clamscan()
    finally:
        trust_mod.SYSTEM_PATH = real_system
    assert found is None and "isn't installed" in why, (found, why)
print("clamscan lookup test passed ✓")

# --- the signature folder: only root and clamav may change it -----------------------------------
with tempfile.TemporaryDirectory() as d:
    mine = Path(d, "db")
    mine.mkdir()
    (mine / "local.ndb").write_text("x\n")
    if os.geteuid() != 0:
        why = clamd_mod.database_problem(str(mine))
        assert why and "a person's account" in why, why
    assert clamd_mod.database_problem("/tmp") and "by anyone" in clamd_mod.database_problem("/tmp")
    assert clamd_mod.database_problem(str(Path(d, "missing"))), "a folder that isn't there isn't safe"
for folder in ("/var/lib/clamav/ensign-test", "/var/lib/clamav"):
    if os.path.isdir(folder):
        assert clamd_mod.database_problem(folder) is None, (folder, clamd_mod.database_problem(folder))
print("signature folder test passed ✓")


# --- no usable clamscan or signature folder: nothing is scanned ---------------------------------
class FakeClamd:
    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def signature_version(self):
        return 27000

    def limits(self):
        return DEFAULT_LIMITS

    def memory_in_use(self):
        return 2**20

    def scan_fd(self, fd, label=""):
        raise AssertionError("clamd is never asked for a verdict")


with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    (tree / "a.txt").write_text("hello")
    config = Config(db_url=f"sqlite:///{d}/s.db", log_file=Path(d, "e.txt"), max_workers=1)
    real = (scanner_mod.find_clamscan, scanner_mod.database_problem, scanner_mod.clamscan_user)
    try:
        scanner_mod.find_clamscan = lambda: (None, "the 'clamscan' command isn't installed")
        try:
            Scanner(config, clamd=FakeClamd()).scan_tree(tree)
            raise AssertionError("no clamscan: nothing is scanned")
        except ClamscanMissing as exc:
            assert "isn't installed" in str(exc) and "never in your PATH" in str(exc), str(exc)
        scanner_mod.find_clamscan = lambda: ("/usr/bin/clamscan", None)
        scanner_mod.clamscan_user = lambda: None
        scanner_mod.database_problem = lambda folder: f"{folder} is owned by uid 1000, a person's account"
        try:
            Scanner(config, clamd=FakeClamd()).scan_tree(tree)
            raise AssertionError("an unsafe signature folder: nothing is scanned")
        except ClamscanMissing as exc:
            assert "isn't safe to use" in str(exc) and "come back \"OK\"" in flat(str(exc)), str(exc)
        scanner_mod.database_problem = lambda folder: None

        def no_clamav_user():
            raise LookupError("no 'clamav' user to run clamscan as")
        scanner_mod.clamscan_user = no_clamav_user
        try:
            Scanner(config, clamd=FakeClamd()).scan_tree(tree)
            raise AssertionError("root with no clamav user: nothing is scanned")
        except ClamscanMissing as exc:
            assert "never as root" in str(exc), str(exc)
    finally:
        scanner_mod.find_clamscan, scanner_mod.database_problem, scanner_mod.clamscan_user = real
    with Session(make_engine(config.db_url)) as session:
        assert session.query(FileRecord).count() == 0, "nothing recorded either"
print("refuse without clamscan test passed ✓")

# --- clamscan dies part-way: the file it was on is an error, the rest are scanned again ----------
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    # Like clamscan: one line per file, in order, after it's done with it.
    # A file starting with CRSH kills it, as a crafted file could.
    stand_in.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> "$(dirname "$0")/runs"\n'
        'for a in "$@"; do case "$a" in /proc/self/fd/*)\n'
        '  case "$(head -c 4 "$a")" in\n'
        '    CRSH) kill -SEGV $$ ;;\n'
        '    EVIL) echo "$a: Test.Evil FOUND" ;;\n'
        '    *) echo "$a: OK" ;;\n'
        '  esac ;; esac; done\n')
    stand_in.chmod(0o755)
    names = ("first.bin", "crash.bin", "evil.bin", "crash2.bin", "last.bin")
    content = {"first.bin": b"fine", "crash.bin": b"CRSH", "evil.bin": b"EVIL", "crash2.bin": b"CRSH",
               "last.bin": b"fine too"}
    fds = []
    for name in names:
        p = Path(d, name)
        p.write_bytes(content[name])
        fds.append(os.open(p, os.O_RDONLY))
    told: list[int] = []
    real_find = clamd_mod.find_clamscan
    clamd_mod.find_clamscan = lambda: (str(stand_in), None)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            got = clamd_mod.scan_fds_with_clamscan(fds, DEFAULT_LIMITS,
                                                   on_result=lambda fd, o: told.append(fd))
    finally:
        clamd_mod.find_clamscan = real_find
        for fd in fds:
            os.close(fd)
    by_name = dict(zip(names, (got[fd] for fd in fds), strict=True))
    assert by_name["first.bin"].status == ScanStatus.CLEAN, by_name
    for crashed in ("crash.bin", "crash2.bin"):
        assert by_name[crashed].status == ScanStatus.ERROR and "stopped while scanning this file" in \
            by_name[crashed].raw and "SIGSEGV" in by_name[crashed].raw, by_name[crashed]
    assert by_name["evil.bin"].status == ScanStatus.INFECTED, "scanned again after the crash"
    assert by_name["last.bin"].status == ScanStatus.CLEAN, "and after the second one"
    assert sorted(told) == sorted(fds), "every file reported exactly once"
    runs = Path(d, "runs").read_text().splitlines()
    assert len(runs) == 6, f"one run, then one after each crash, for each of the two passes: {runs}"
    assert all(("--scan-html=no" in r) == (i >= 3) for i, r in enumerate(runs)), runs
print("clamscan crash recovery test passed ✓")

# --- files reach clamscan through memory, never by a path it opens again -----------------------
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    # Notes what each argument really is, and judges it by its content.
    stand_in.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do case "$a" in /proc/self/fd/*)\n'
        '  readlink "$a" >> "$(dirname "$0")/seen"\n'
        '  case "$(head -c 4 "$a")" in EVIL) echo "$a: Test.Evil FOUND" ;; *) echo "$a: OK" ;; esac ;;\n'
        '  esac; done\n')
    stand_in.chmod(0o755)
    files = {"a.txt": b"fine", "evil.bin": b"EVIL inside", "changed.txt": b"before"}
    fds = {}
    for name, data in files.items():
        Path(d, name).write_bytes(data)
        fds[name] = os.open(Path(d, name), os.O_RDONLY)
    import hashlib  # noqa: E402
    digests = {fds[n]: hashlib.sha256(files[n]).hexdigest() for n in files}
    Path(d, "changed.txt").write_bytes(b"after!")   # changed in place after it was hashed
    config = Config(db_url=f"sqlite:///{d}/s.db", log_file=Path(d, "e.txt"), max_workers=1)
    s = Scanner(config, clamd=FakeClamd())
    real = (clamd_mod.find_clamscan, scanner_mod.clamscan_user, scanner_mod.handover_room)
    clamd_mod.find_clamscan = lambda: (str(stand_in), None)
    scanner_mod.clamscan_user = lambda: None
    try:
        rehashed: dict[int, str] = {}
        got = s.run_clamscan(list(fds.values()), "test", digests=digests, rehashed=rehashed)
        seen = Path(d, "seen").read_text().splitlines()
        assert len(seen) == 6 and all(line.startswith("/memfd:") for line in seen), \
            f"clamscan only ever sees in-memory copies: {seen}"
        assert got[fds["a.txt"]].status == ScanStatus.CLEAN, got
        assert got[fds["evil.bin"]].status == ScanStatus.INFECTED, got
        assert got[fds["changed.txt"]].status == ScanStatus.CLEAN, "scanned as it is now"
        assert rehashed == {fds["changed.txt"]: hashlib.sha256(b"after!").hexdigest()}, \
            f"the verdict goes with the hash of what was scanned: {rehashed}"
        memfds = [fd for fd in os.listdir("/proc/self/fd")
                  if os.path.exists(f"/proc/self/fd/{fd}")
                  and os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:ensign")]
        assert memfds == [], "every copy is closed"
        # Room for little at a time, but plenty for one file alone: each goes
        # alone, still through memory, never by path.
        Path(d, "seen").unlink()
        scanner_mod.handover_room = lambda: (4, 10**9)
        got = s.run_clamscan([fds["a.txt"], fds["evil.bin"]], "test")
        seen = Path(d, "seen").read_text().splitlines()
        assert len(seen) == 4 and all(line.startswith("/memfd:") for line in seen), seen   # twice each
        assert got[fds["evil.bin"]].status == ScanStatus.INFECTED, got
        # No room in memory: read by path, and said so.
        Path(d, "seen").unlink()
        scanner_mod.handover_room = lambda: (0, 0)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            got = s.run_clamscan([fds["evil.bin"]], "test")
        assert got[fds["evil.bin"]].status == ScanStatus.INFECTED, got
        assert Path(d, "seen").read_text().startswith(d), "read by its path"
        assert "reads them by their path" in flat(said.getvalue()), said.getvalue()
    finally:
        clamd_mod.find_clamscan, scanner_mod.clamscan_user, scanner_mod.handover_room = real
        for fd in fds.values():
            os.close(fd)
print("through memory test passed ✓")
# A file changed after it was hashed: the record keeps the hash of what clamscan read.
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    stand_in.write_text("#!/bin/sh\nfor a; do case \"$a\" in /proc/self/fd/*) echo \"$a: OK\";; esac; done\n")
    stand_in.chmod(0o755)
    tree = Path(d, "tree")
    tree.mkdir()
    target = tree / "log.txt"
    target.write_bytes(b"first")
    config = Config(db_url=f"sqlite:///{d}/s.db", log_file=Path(d, "e.txt"), max_workers=1)
    s = Scanner(config, clamd=FakeClamd())
    real = (clamd_mod.find_clamscan, scanner_mod.find_clamscan, scanner_mod.database_problem,
            scanner_mod.clamscan_user, Scanner._queue)
    clamd_mod.find_clamscan = scanner_mod.find_clamscan = lambda: (str(stand_in), None)
    scanner_mod.database_problem = lambda folder: None
    scanner_mod.clamscan_user = lambda: None

    def queue_then_change(self, item):
        target.write_bytes(b"second, after the hash")   # same file, new bytes
        return real[4](self, item)
    Scanner._queue = queue_then_change
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            s.process_file(target)
    finally:
        (clamd_mod.find_clamscan, scanner_mod.find_clamscan, scanner_mod.database_problem,
         scanner_mod.clamscan_user, Scanner._queue) = real
    import hashlib  # noqa: E402
    with Session(s.engine) as session:
        row = session.query(FileRecord).one()
    assert row.scan_status == "clean" and row.file_hash == hashlib.sha256(b"second, after the hash").hexdigest(), \
        (row.scan_status, row.file_hash)
    with contextlib.redirect_stdout(io.StringIO()):
        stats = s.scan_tree(tree)
    assert stats.unchanged == 0, "and it's scanned again next run: it changed"
print("changed after hashing test passed ✓")


# --- --clamscan-debug: what ClamAV skipped while saying "OK" ---------------------------------
R = clamd_mod.cut_short_reasons
P = "LibClamAV debug: "
assert "steps" in R(P + "cli_pcre_match: pcre_exec: match limit exceeded\n")
assert "depth" in R(P + "cli_pcre_match: pcre_exec: recursive limit exceeded")
assert "MaxHTMLNormalize" in R(P + "cli_scanhtml: exiting (file larger than MaxHTMLNormalize)")
assert "partitions" in R(P + "cli_scanmbr: maximum partitions reached")
assert "code signature" in R(P + "Descriptor[3]: halting after file scan because: The scanned object "
                                 "was verified and deemed trusted")
assert "Can't parse data" in R(P + "Descriptor[6]: Continuing after file scan resulted with: Can't parse data")
assert "max recursion" in R(P + "Descriptor[6]: Continuing after file scan resulted with: "
                                "Exceeded max recursion depth")
assert R(P + "Descriptor[6]: Continuing after file scan resulted with: No viruses detected") is None
assert R(P + "Descriptor[6]: Continuing after file scan resulted with: Virus(es) detected") is None
assert R("cli_pcre_match: pcre_exec: match limit exceeded") is None, "only ClamAV's debug lines count"
assert R(P + "Scanning /proc/self/fd/3") is None
# Archives ClamAV couldn't unpack, which it still calls "OK" (a part of a
# split set, say), in ClamAV 1.5.4's words. A whole archive logs none of these.
assert "RAR" in (R(P + "RAR: Error extracting file: big.bin") or ""), "a file in a RAR not unpacked"
assert "RAR" in (R(P + "RAR: File not found, Extraction failed!") or "")
assert "RAR" in (R(P + "RAR: Error (5) reading file header!") or ""), "a RAR's file list not read"
assert "7z" in (R(P + "cli_7unz: error 6") or ""), "a 7z not unpacked"
argv = clamd_mod.CLAMSCAN_LIMITS
assert f"--pcre-match-limit={clamd_mod.CLAMAV_PCRE_MATCH_LIMIT}" in argv and \
    f"--pcre-recmatch-limit={clamd_mod.CLAMAV_PCRE_DEPTH_LIMIT}" in argv and \
    f"--max-rechwp3={clamd_mod.CLAMAV_HWP3_DEPTH}" in argv, "the three are raised, not lifted"
print("debug log reading test passed ✓")

# Pinning a line to its file: a stand-in clamscan that, like the real one,
# writes debug lines with no file named in them.
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    stand_in.write_text(
        "#!/bin/sh\n"
        'echo "run $*" >> "$(dirname "$0")/runs"\n'
        'for a in "$@"; do case "$a" in /proc/self/fd/*)\n'
        '  case "$(head -c 4 "$a")" in\n'
        '    SKIP) echo "LibClamAV debug: cli_pcre_match: pcre_exec: match limit exceeded" >&2;'
        ' echo "$a: OK" ;;\n'
        '    EVIL) echo "$a: Test.Evil FOUND" ;;\n'
        '    *) echo "LibClamAV debug: Descriptor[3]: Continuing after file scan resulted with:'
        ' No viruses detected" >&2; echo "$a: OK" ;;\n'
        '  esac ;; esac; done\n')
    stand_in.chmod(0o755)
    content = {f"f{i}": b"fine" for i in range(8)}
    content.update({"f2": b"SKIP part", "f6": b"SKIP too", "f5": b"EVIL"})
    fds = []
    for name in sorted(content):
        Path(d, name).write_bytes(content[name])
        fds.append(os.open(Path(d, name), os.O_RDONLY))
    real_find = clamd_mod.find_clamscan
    clamd_mod.find_clamscan = lambda: (str(stand_in), None)
    told: list[int] = []
    try:
        got = clamd_mod.scan_fds_with_clamscan(fds, DEFAULT_LIMITS, debug=True,
                                               on_result=lambda fd, o: told.append(fd))
        plain = clamd_mod.scan_fds_with_clamscan(fds, DEFAULT_LIMITS)
    finally:
        clamd_mod.find_clamscan = real_find
        for fd in fds:
            os.close(fd)
    by_name = dict(zip(sorted(content), (got[fd] for fd in fds), strict=True))
    assert {n for n, o in by_name.items() if o.status == ScanStatus.INCOMPLETE} == {"f2", "f6"}, by_name
    assert "ran out of steps" in by_name["f2"].raw and "debug log" in by_name["f2"].raw, by_name["f2"]
    assert by_name["f5"].status == ScanStatus.INFECTED, "a hit stays a hit"
    assert all(by_name[n].status == ScanStatus.CLEAN for n in ("f0", "f1", "f3", "f4", "f7")), by_name
    assert sorted(told) == sorted(fds), "each file reported once, when its result is final"
    lines = Path(d, "runs").read_text().splitlines()
    for raw_pass in (False, True):   # each of the two passes pins its own (see raw_pass_test)
        runs = sum(("--scan-html=no" in line) == raw_pass for line in lines)
        assert runs < len(content) + 1 + 8, f"found by halving, not one run per file: {runs} runs"
    assert all(o.status != ScanStatus.INCOMPLETE for o in plain.values()), "without debug: as before"
print("debug pinning test passed ✓")

# The scanner: --clamscan-debug's finding stands until the file changes or a
# --clamscan-debug run says otherwise; such a file is rescanned as signatures
# move on; a crash is said at once.
with tempfile.TemporaryDirectory() as d:
    stand_in = Path(d, "clamscan")
    stand_in.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do case "$a" in /proc/self/fd/*)\n'
        '  case "$(head -c 4 "$a")" in\n'
        '    SKIP) [ -n "$DEBUGGING" ] || true; for x in "$@"; do [ "$x" = --debug ] &&'
        ' echo "LibClamAV debug: cli_scanscript: exiting (file larger than MaxScriptSize)" >&2; done;'
        ' echo "$a: OK" ;;\n'
        '    CRSH) kill -SEGV $$ ;;\n'
        '    *) echo "$a: OK" ;;\n'
        '  esac ;; esac; done\n')
    stand_in.chmod(0o755)
    tree = Path(d, "tree")
    tree.mkdir()
    (tree / "big.js").write_bytes(b"SKIP a script")
    (tree / "ok.txt").write_bytes(b"fine")
    config = Config(db_url=f"sqlite:///{d}/s.db", log_file=Path(d, "e.txt"), max_workers=1,
                    rescan_after_signature_updates=7)

    class VersionedClamd(FakeClamd):
        version = 27000

        def signature_version(self):
            return self.version
    clamd_stub = VersionedClamd()
    real = (clamd_mod.find_clamscan, scanner_mod.find_clamscan, scanner_mod.database_problem,
            scanner_mod.clamscan_user)
    clamd_mod.find_clamscan = scanner_mod.find_clamscan = lambda: (str(stand_in), None)
    scanner_mod.database_problem = lambda folder: None
    scanner_mod.clamscan_user = lambda: None

    def run(debug: bool):
        s = Scanner(config, clamd=clamd_stub)
        s.clamscan_debug = debug
        with contextlib.redirect_stdout(io.StringIO()) as out:
            stats = s.scan_tree(tree)
        with Session(s.engine) as session:
            rows = {r.filename: (r.scan_status, r.scan_result) for r in session.query(FileRecord)}
        return rows, stats, out.getvalue()
    try:
        rows, _, _ = run(debug=True)
        assert rows["big.js"][0] == "incomplete" and "MaxScriptNormalize" in rows["big.js"][1], rows
        assert rows["ok.txt"][0] == "clean", rows
        clamd_stub.version += 10                       # due for a signature rescan
        rows, stats, _ = run(debug=False)
        assert stats.sig_rescan == 2, f"the cut-short file is rescanned like a clean one: {stats}"
        assert rows["big.js"][0] == "incomplete", "a run without the debug log can't clear it"
        (tree / "big.js").write_bytes(b"now an ordinary file")
        rows, _, _ = run(debug=False)
        assert rows["big.js"][0] == "clean", "changed content: the old finding doesn't apply"
        (tree / "crash.bin").write_bytes(b"CRSH")
        with contextlib.redirect_stderr(io.StringIO()):
            rows, _, said = run(debug=False)
        assert rows["crash.bin"][0] == "error", rows
        assert "clamscan crashed while scanning crash.bin" in flat(said), said
    finally:
        (clamd_mod.find_clamscan, scanner_mod.find_clamscan, scanner_mod.database_problem,
         scanner_mod.clamscan_user) = real
print("debug findings kept test passed ✓")

# --- never more open files than the limit allows, however batches pile up --------------------
# Workers waiting with full batches each hold one: with a low open-file
# limit, slow clamscans and many small files, nothing may fail to open.
with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    for i in range(6000):
        (tree / f"f{i}.txt").write_text(f"{i}\n")
    script = Path(d, "run.py")
    script.write_text(f"""
import os, resource, sys, time
sys.path.insert(0, {str(ROOT)!r})
sys.path.insert(0, {str(ROOT / "tests")!r})
resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 2000))
import contextlib, io
from pathlib import Path
from sqlalchemy.orm import Session
import fakescan
from ensign_scan import scanner as scanner_mod
from ensign_scan.clamd import DEFAULT_LIMITS, ScanOutcome
from ensign_scan.config import Config
from ensign_scan.models import FileRecord, ScanStatus
fakescan.route()
real_run = scanner_mod.Scanner.run_clamscan
def slow(self, fds, label, on_result=None, **kw):
    copies = [os.dup(fd) for fd in fds]  # the real run holds a memory copy of each
    try:
        time.sleep(0.3)                 # batches pile up behind it
        return real_run(self, fds, label, on_result, **kw)
    finally:
        for c in copies:
            os.close(c)
scanner_mod.Scanner.run_clamscan = slow
class Clamd:
    def daemon_uid(self): return 990
    def signature_version(self): return 27000
    def limits(self): return DEFAULT_LIMITS
    def memory_in_use(self): return 2**20
    def scan_fd(self, fd, label=""): return ScanOutcome(ScanStatus.CLEAN, "OK")
cfg = Config(db_url="sqlite:///{d}/s.db", log_file=Path("{d}", "e.txt"), max_workers=8, max_clamscans=2)
s = scanner_mod.Scanner(cfg, clamd=Clamd())
with contextlib.redirect_stdout(io.StringIO()):
    s.scan_tree(Path("{tree}"))
with Session(s.engine) as session:
    rows = session.query(FileRecord.scan_status, FileRecord.scan_result).all()
bad = [r for r in rows if r[0] != "clean"]
print(len(rows), len(bad), bad[:2], s._clamscans.batch_files)
""")
    out = subprocess.run([_sys_path.executable, str(script)], capture_output=True, text=True, timeout=600)
    assert out.returncode == 0, out.stderr[-2000:]
    total, bad = out.stdout.split()[:2]
    assert total == "6000" and bad == "0", f"every file scanned, none failing to open: {out.stdout}"
print("open-file limit test passed ✓")

# --- the upgrade: every older verdict is scanned again once; the sweep's results stay -----------
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "system.db")
    engine = make_engine(f"sqlite:///{path}")
    rows = {
        "clean.txt": ("clean", "/home/USER/clean.txt: OK"),
        "old-clamscan.bin": ("clean", "clamscan: OK"),
        "hit.exe": ("infected", "/home/USER/hit.exe: Test.Evil FOUND"),
        "allowed.dll": ("allowed", "clamscan: Test.Evil FOUND"),
        "swept-hit.img": ("infected", "sweep: Test.Evil FOUND in bytes 0-10 of 99."),
        "swept.img": ("incomplete", "swept: nothing found in the raw bytes (9 slices); not a full scan"),
        "broken.bin": ("error", "clamscan: no result"),
        "pending.txt": ("pending", None),
    }
    with Session(engine) as session:
        for name, (status, result) in rows.items():
            session.add(FileRecord(filepath=f"/home/USER/{name}", filename=name, file_hash="aa",
                                   scan_status=status, scan_result=result, ctime_ns=123))
        session.commit()
    engine.dispose()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 4")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        ctimes = {r.filename: r.ctime_ns for r in session.query(FileRecord)}
    again = {name for name, c in ctimes.items() if c is None}
    assert again == {"clean.txt", "old-clamscan.bin", "hit.exe", "allowed.dll"}, ctimes
    engine.dispose()
print("clamscan verdicts upgrade test passed ✓")

# Version 6 (encrypted archives and split parts): every clean or
# allowed verdict is a new baseline, scanned again on the next run; the rest
# are left alone (flagged files are rescanned every run anyway).
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "system.db")
    engine = make_engine(f"sqlite:///{path}")
    rows = {
        "clean.zip": ("clean", "clamscan: OK"),
        "allowed.dll": ("allowed", "clamscan: Test.Evil FOUND"),
        "hit.exe": ("infected", "clamscan: Test.Evil FOUND"),
        "limit.bin": ("incomplete", "clamscan: Heuristics.Limits.Exceeded.MaxFileSize FOUND"),
        "swept.img": ("incomplete", "swept: nothing found in the raw bytes (9 slices); not a full scan"),
        "swept-hit.img": ("infected", "sweep: Test.Evil FOUND in bytes 0-10 of 99."),
        "broken.bin": ("error", "clamscan: no result"),
    }
    with Session(engine) as session:
        for name, (status, result) in rows.items():
            session.add(FileRecord(filepath=f"/data/{name}", filename=name, file_hash="aa",
                                   scan_status=status, scan_result=result, ctime_ns=123))
        session.commit()
    engine.dispose()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 5")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        ctimes = {r.filename: r.ctime_ns for r in session.query(FileRecord)}
    again = {name for name, c in ctimes.items() if c is None}
    # Version 6's new baseline for clean and allowed files, then version 9's
    # (raw_pass_test): every clamscan verdict once more, the sweep's left alone.
    assert again == {"clean.zip", "allowed.dll", "hit.exe", "limit.bin"}, \
        f"a new baseline for clean and allowed files, then every clamscan verdict: {ctimes}"
    engine.dispose()
print("archive baseline upgrade test passed ✓")

# --- clamscan's stderr: only a bounded tail is kept, however much it says ----------------------------
import tempfile as _tf2, tracemalloc as _tm  # noqa: E402
from ensign_scan import clamd as _clamd  # noqa: E402

with _tf2.TemporaryFile() as err:
    err.write(b"LibClamAV Warning: x\n" * 200_000 + b"A" * (32 * 2**20) + b"\nLibClamAV Error: the last one\n")
    err.seek(0)
    _tm.start()
    tail = _clamd._stderr_tail(err, None)
    peak = _tm.get_traced_memory()[1]
    _tm.stop()
assert tail.strip().splitlines()[-1] == "LibClamAV Error: the last one", tail[-200:]
assert peak < 4 * 2**20, f"clamscan's stderr took {peak >> 20} MiB to read"
print("clamscan stderr tail test passed ✓")

# --- with the real clamscan: what ClamAV's defaults pass as "OK" is found -----------------------
clamd_mod.SANDBOX = True
if not shutil.which("clamscan", path=trust_mod.SYSTEM_PATH):
    print("\nAll clamscan-only tests passed ✓ (real-clamscan test skipped: install clamscan)")
    raise SystemExit(0)

with tempfile.TemporaryDirectory() as d:
    db = Path(d, "db")
    db.mkdir()

    def hexed(text: str) -> str:
        return text.encode().hex()

    # Each signature matches only in its own way (normalised HTML, normalised
    # text, a regular expression), built from pieces so this file never holds
    # a pattern whole.
    html_mark, text_mark = "ensignhtml" + "marker", "ensign text " + "marker"
    (db / "t.ndb").write_text(f"T.Html:3:*:{hexed(html_mark)}\nT.Text:7:*:{hexed(text_mark)}\n")
    (db / "t.ldb").write_text(
        f"T.Regex;Engine:81-255,Target:0;0&1;{hexed('ensignbt')};0/(x+x+)+y/\n")
    files = {
        # 41 MiB of HTML: past MaxHTMLNormalize (40M). Upper case, so only
        # the normalised (lower-cased) copy matches.
        "big.html": b"<html><body><b>EnsignHTML" + b"MARKER</b><p>" + b"x" * (41 * 2**20) + b"</p></body></html>",
        # 21 MiB of text: past MaxScriptNormalize (20M).
        "big.txt": b"ENSIGN   TEXT\t\tMARKER\n" + b"filler text line\n" * (21 * 2**20 // 17),
        # A regular expression that backtracks past PCREMatchLimit (100000).
        "backtrack.bin": b"ensignbt " + b"x" * 24 + b"z then xxy\n",
    }
    fds = {}
    for name, data in files.items():
        Path(d, name).write_bytes(data)
        fds[name] = os.open(Path(d, name), os.O_RDONLY)
    try:
        # ClamAV's own defaults miss every one of them, and say OK.
        defaults = subprocess.run(
            ["clamscan", "--no-summary", "--alert-exceeds-max", f"--database={db}",
             *(str(Path(d, n)) for n in files)], capture_output=True, text=True).stdout
        for name in files:
            assert f"{name}: OK" in defaults, f"ClamAV's default limits pass {name}: {defaults}"
        limits = ClamdLimits(100 * 2**20, 400 * 2**20, str(db), False, "test")
        got = clamd_mod.scan_fds_with_clamscan(list(fds.values()), limits, max_scantime_ms=0)
    finally:
        for fd in fds.values():
            os.close(fd)
    by_name = {name: got[fd] for name, fd in fds.items()}
    assert by_name["big.html"].threat_name == "T.Html.UNOFFICIAL", by_name["big.html"]
    assert by_name["big.txt"].threat_name == "T.Text.UNOFFICIAL", by_name["big.txt"]
    assert by_name["backtrack.bin"].threat_name == "T.Regex.UNOFFICIAL", by_name["backtrack.bin"]
print("real clamscan lifted limits test passed ✓")

# With the real clamscan: an encrypted archive ClamAV can't open isn't "OK"
# (tests/data/encrypted.zip: one text file, password-protected).
ENCRYPTED_ZIP = Path(__file__).resolve().parent / "data" / "encrypted.zip"
with tempfile.TemporaryDirectory() as d:
    db = Path(d, "db")
    db.mkdir()
    (db / "t.ndb").write_text(f"T.Never:0:*:{'ensign-never-' .encode().hex()}{'present'.encode().hex()}\n")
    defaults = subprocess.run(["clamscan", "--no-summary", f"--database={db}", "-"],
                              stdin=ENCRYPTED_ZIP.open("rb"), capture_output=True, text=True).stdout
    assert "stdin: OK" in defaults, f"ClamAV's defaults pass an encrypted zip as OK: {defaults}"
    fd = os.open(ENCRYPTED_ZIP, os.O_RDONLY)
    try:
        got = clamd_mod.scan_fds_with_clamscan([fd], ClamdLimits(100 * 2**20, 400 * 2**20, str(db),
                                                                 False, "test"), max_scantime_ms=0)[fd]
    finally:
        os.close(fd)
    assert got.status == ScanStatus.INCOMPLETE and got.threat_name == "Heuristics.Encrypted.Zip", \
        f"an encrypted zip ClamAV couldn't open came back {got.status.value}: {got.raw}"
    assert "encrypted" in (clamd_mod.partly_scanned(got.raw) or ""), got.raw
print("real clamscan encrypted archive test passed ✓")

# With the real clamscan and --clamscan-debug: past the raised step limit, a
# file ClamAV says "OK" to is found to be not fully scanned; a zip whose
# member name forges that very log line marks only itself.
with tempfile.TemporaryDirectory() as d:
    db = Path(d, "db")
    db.mkdir()
    (db / "t.ldb").write_text(
        f"T.Regex;Engine:81-255,Target:0;0&1;{'ensignbt'.encode().hex()};0/(x+x+)+y/\n")
    import zipfile  # noqa: E402
    files = {"plain.txt": b"nothing here\n",
             "steps.bin": b"ensignbt " + b"x" * 30 + b"z then xxy\n"}   # about 2^30 steps
    for name, data in files.items():
        Path(d, name).write_bytes(data)
    with zipfile.ZipFile(Path(d, "forged.zip"), "w") as z:
        z.writestr("a\nLibClamAV debug: cli_pcre_match: pcre_exec: match limit exceeded\nb", "hi")
    names = ["plain.txt", "steps.bin", "forged.zip"]
    fds = [os.open(Path(d, n), os.O_RDONLY) for n in names]
    try:
        limits = ClamdLimits(100 * 2**20, 400 * 2**20, str(db), False, "test")
        got = clamd_mod.scan_fds_with_clamscan(fds, limits, max_scantime_ms=0, debug=True)
    finally:
        for fd in fds:
            os.close(fd)
    by_name = dict(zip(names, (got[fd] for fd in fds), strict=True))
    assert by_name["plain.txt"].status == ScanStatus.CLEAN, by_name
    assert by_name["steps.bin"].status == ScanStatus.INCOMPLETE and "steps" in by_name["steps.bin"].raw, by_name
    assert by_name["forged.zip"].status == ScanStatus.INCOMPLETE, "a forged line marks the file it's in"
print("real clamscan debug test passed ✓")

# With --clamscan-debug, every signature is still found. clamscan --debug was
# seen missing the second of two signatures in a large HTML page (both match
# its normalised copy), so the verdicts come from a run without --debug.
with tempfile.TemporaryDirectory() as d:
    db = Path(d, "db")
    db.mkdir()
    mark = b"ensign-debug-allmatch-marker"
    (db / "t.ndb").write_text(f"T.Any:0:*:{mark.hex()}\nT.Html:3:*:{mark.hex()}\n")
    page = Path(d, "page.html")
    line = b"<p>lorem ipsum dolor sit amet consectetur</p>\n"
    with open(page, "wb") as f:   # upper case: only the normalised copy (lower case) matches
        f.write(b"<html><body><p>" + mark.upper() + b"</p>\n" + line * (20 * 2**20 // len(line))
                + b"</body></html>\n")
    fd = os.open(page, os.O_RDONLY)
    try:
        limits = ClamdLimits(100 * 2**20, 400 * 2**20, str(db), False, "test")
        got = clamd_mod.scan_fds_with_clamscan([fd], limits, max_scantime_ms=0, debug=True)[fd]
    finally:
        os.close(fd)
    assert got.status == ScanStatus.INFECTED, got
    assert {n for n, _e in got.signatures} == {"T.Any.UNOFFICIAL", "T.Html.UNOFFICIAL"}, got
print("real clamscan debug allmatch test passed ✓")

print("\nAll clamscan-only tests passed ✓")

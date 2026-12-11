"""Ensign never drops its own SQLite locks by opening its own database files.
Run: python3 tests/owndb_test.py   (as your normal user)

close() cancels every POSIX lock the process holds on that file. A scan that
opened and closed system.db, -wal or -shm (they sit in the data folder, which
a scan of the home folder reaches, and a hardlink can be anywhere) dropped
the locks of its own connections; another process opening the database then
reset -shm under the run (SIGBUS) or deleted -wal and -shm (corruption).
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import ast  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402
import sqlite3  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import textwrap  # noqa: E402

from sqlalchemy import text  # noqa: E402

from ensign_scan import db, owndb  # noqa: E402
from ensign_scan.fsutil import open_for_scan  # noqa: E402

# While a connection is open in WAL mode, SQLite holds two shared locks: one
# on byte 128 of -shm (its "still connected" byte) and one on the database
# file itself, at 1 GiB + 2. A second process asks the kernel who holds
# each: no timing, no race. (-wal has no locks of its own.)
_PROBE = textwrap.dedent("""
    import fcntl, struct, sys
    f = open(sys.argv[1], "rb+")
    lk = struct.pack("hhqqi4x", fcntl.F_WRLCK, 0, int(sys.argv[2]), 1, 0)
    t, _, _, _, pid = struct.unpack("hhqqi4x", fcntl.fcntl(f.fileno(), fcntl.F_GETLK, lk))
    print(pid if t != fcntl.F_UNLCK else 0)
""")


def holder(path: str, byte: int) -> int:
    out = subprocess.run([sys.executable, "-I", "-c", _PROBE, path, str(byte)], capture_output=True, text=True,
                         check=True)
    return int(out.stdout)


def locks_held() -> list[str]:
    """Which of SQLite's two locks this process has lost."""
    lost = []
    if holder(database + "-shm", 128) != os.getpid():
        lost.append("its lock on -shm")
    if holder(database, 2**30 + 2) != os.getpid():
        lost.append("its lock on the database file")
    return lost


def digest_elsewhere(path: str) -> str:
    """SHA-256 read by another process: reading it here would drop the locks."""
    code = "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())"
    return subprocess.run([sys.executable, "-I", "-c", code, path], capture_output=True, text=True,
                          check=True).stdout.strip()


work = tempfile.mkdtemp()
data, elsewhere = os.path.join(work, "data"), os.path.join(work, "Downloads")
os.mkdir(data)
os.mkdir(elsewhere)
database = os.path.join(data, "system.db")
engine = db.make_engine(f"sqlite:///{database}")
held = engine.connect()
held.execute(text("CREATE TABLE IF NOT EXISTS t (x)"))
held.execute(text("INSERT INTO t VALUES (1)"))
held.commit()
held.execute(text("SELECT count(*) FROM t")).fetchall()
hardlink = os.path.join(elsewhere, "invoice.pdf")
os.link(database, hardlink)
assert not locks_held(), f"setup: SQLite doesn't hold {locks_held()}"

# --- 1. Opening Ensign's own files, under any name, leaves SQLite's locks alone
for path in (database, database + "-wal", database + "-shm", hardlink):
    fd, st = open_for_scan(_Path(path))
    copied = os.fstat(fd)
    original = owndb.original_of(fd) if hasattr(owndb, "original_of") else None
    os.close(fd)
    assert not locks_held(), f"open_for_scan({os.path.basename(path)}) made SQLite lose {locks_held()}"
    assert (st.st_dev, st.st_ino) == (os.stat(path).st_dev, os.stat(path).st_ino), \
        f"the stat returned isn't the original's: {path}"
    assert (copied.st_dev, copied.st_ino) != (st.st_dev, st.st_ino), f"handed the file itself: {path}"
    assert original == os.path.realpath(path), (original, path)

# --- 2. The copy holds the same bytes
fd, st = open_for_scan(_Path(database))
try:
    got = hashlib.sha256(os.pread(fd, st.st_size + 1, 0)).hexdigest()
finally:
    os.close(fd)
assert got == digest_elsewhere(database), "the copy's bytes differ from the database's"
assert not locks_held(), locks_held()

# --- 3. The other places that open a file directly keep the locks too
from ensign_scan import persistence, personal  # noqa: E402
persistence._sha256_nofollow(hardlink)
assert not locks_held(), f"persistence's open made SQLite lose {locks_held()}"
personal._hash_now(hardlink)
assert not locks_held(), f"personal's open made SQLite lose {locks_held()}"

# --- 4. Failures say why, and never hand back the file itself
with open(os.path.join(work, "plain.txt"), "w") as f:
    f.write("not a database")
handle = os.open(database, os.O_PATH | os.O_CLOEXEC)
try:
    real = os.fstat(handle)
    for kwargs, expect in (
            ({"own": "/nonexistent-ensign-folder/system.db"}, "No such file"),
            ({"own": database, "st": os.stat(os.path.join(work, "plain.txt"))}, "changed between")):
        try:
            owndb.copy(handle, database, kwargs.get("st", real), kwargs["own"])
            raise AssertionError(f"copy succeeded: {kwargs}")
        except owndb.CopyFailed as exc:
            assert expect in str(exc) and "Ensign's own database" in str(exc), str(exc)
    saved = owndb._HELPER
    owndb._HELPER = _Path(work) / "missing-helper.py"
    try:
        owndb.copy(handle, database, real, database)
        raise AssertionError("a helper that can't run copied the file")
    except owndb.CopyFailed as exc:
        assert "Ensign's own database" in str(exc), str(exc)
    finally:
        owndb._HELPER = saved
finally:
    os.close(handle)
assert not locks_held(), locks_held()

# --- 5. Every place Ensign opens SQLite registers the file
# Top-level functions and methods only: one that registers covers the
# functions nested in it (an engine's connect hook, say).
def _top_functions(tree):
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node
        elif isinstance(node, ast.ClassDef):
            yield from (n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))


checked = 0
for module in sorted((ROOT / "ensign_scan").glob("*.py")):
    if module.name == "owndb.py":
        continue
    for fn in _top_functions(ast.parse(module.read_text())):
        calls = {ast.unparse(c.func) for c in ast.walk(fn) if isinstance(c, ast.Call)}
        opens = {c for c in calls if c.endswith("sqlite3.connect") or c.endswith("create_engine")}
        attaches = any(isinstance(n, ast.Constant) and isinstance(n.value, str) and "ATTACH" in n.value
                       for n in ast.walk(fn))
        if opens or attaches:
            checked += 1
            assert any(c.endswith("owndb.register") for c in calls), \
                f"{module.name}: {fn.name}() opens SQLite without owndb.register()"
assert checked >= 10, f"the check found only {checked} places that open SQLite: it's missing them"

# --- 9. A copy's inode number, given to a new file once the copy is gone,
# doesn't make that file "Ensign's own database"
stranger = os.path.join(elsewhere, "report.txt")
with open(stranger, "w") as f:
    f.write("someone else's file")
fd = os.open(stranger, os.O_RDONLY)
try:
    now = os.fstat(fd)
    gone = os.stat_result((now.st_mode, now.st_ino, now.st_dev, 0, now.st_uid, now.st_gid, now.st_size,
                           0, 0, 0))   # the closed copy's: same numbers, no name, an older ctime
    owndb._copies[(now.st_dev, now.st_ino)] = (database, gone)
    assert owndb.original_of(fd) is None, "a file given a closed copy's inode number was named as the database"
    assert owndb.as_copied(fd) is None
finally:
    os.close(fd)

# --- 10. A Python without os.copy_file_range (it's only there when the C
# library has it) copies by reading and writing
from ensign_scan import owncopy  # noqa: E402

source = os.path.join(elsewhere, "source.bin")
with open(source, "wb") as f:
    f.write(os.urandom(3 * 2**20 + 7))
saved_range = os.__dict__.pop("copy_file_range", None)
try:
    src = os.open(source, os.O_RDONLY)
    dst = os.open(elsewhere, os.O_TMPFILE | os.O_RDWR, 0o600)
    try:
        try:
            owncopy._copy(src, dst)
        except AttributeError as exc:
            raise AssertionError(f"with no copy_file_range, the copy failed instead of reading and writing: "
                                 f"{exc}") from None
        assert os.pread(dst, 4 * 2**20, 0) == open(source, "rb").read(), "the copy's bytes differ"
    finally:
        os.close(src)
        os.close(dst)
finally:
    if saved_range is not None:
        os.copy_file_range = saved_range

# --- 6. The crash itself: a busy run, the data folder scanned, another process opening the database
crash = textwrap.dedent(f"""
    import os, subprocess, sys, threading
    sys.path.insert(0, {str(ROOT)!r})
    from pathlib import Path
    from sqlalchemy import text
    from ensign_scan import db
    from ensign_scan.fsutil import open_for_scan
    folder = sys.argv[1]; database = os.path.join(folder, "system.db")
    engine = db.make_engine(f"sqlite:///{{database}}")
    with engine.begin() as c:
        c.execute(text("CREATE TABLE t (x)"))
    def busy():
        while True:
            with engine.begin() as c:
                c.execute(text("INSERT INTO t VALUES (1)"))
                c.execute(text("SELECT count(*) FROM t")).fetchall()
    threading.Thread(target=busy, daemon=True).start()
    other = ("import sqlite3,sys; c=sqlite3.connect(sys.argv[1], timeout=5); "
             "c.execute('select count(*) from t').fetchone(); c.close()")
    for _ in range(100):
        for name in ("system.db", "system.db-shm", "system.db-wal"):
            try:
                fd, _st = open_for_scan(Path(folder, name))
                os.close(fd)
            except FileNotFoundError:
                pass
        subprocess.run([sys.executable, "-I", "-c", other, database], stderr=subprocess.DEVNULL)
    print("survived")
""")
stress = tempfile.mkdtemp()
try:
    run = subprocess.run([sys.executable, "-I", "-c", crash, stress], capture_output=True, text=True,
                         timeout=600)
except subprocess.TimeoutExpired:
    raise AssertionError("the busy-run test didn't finish in 10 minutes") from None
assert run.returncode == 0 and "survived" in run.stdout, \
    f"a run that scanned its own data folder died (exit {run.returncode}): {run.stderr[-500:]}"

# --- 7. A real scan of a folder holding Ensign's own data folder
import contextlib  # noqa: E402
import io  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan.config import Config  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402


sys.path.insert(0, str(ROOT / "tests"))
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from the fake clamd below


class FakeClamd:
    """Just enough of ClamdClient for Scanner: everything is clean."""

    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27455

    def max_threads(self):
        return 2

    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


home = tempfile.mkdtemp()
os.mkdir(os.path.join(home, "data"))
config = Config(db_url=f"sqlite:///{home}/data/system.db", log_file=_Path(home, "data", "error_logs.txt"),
                max_workers=2)
scanner = Scanner(config, clamd=FakeClamd())
with contextlib.redirect_stdout(io.StringIO()) as out:
    scanner.scan_tree(_Path(home))
own_db = os.path.join(home, "data", "system.db")
with Session(scanner.engine) as session:
    saved = {r.filepath: r.scan_status for r in session.query(FileRecord)}
assert saved.get(own_db) == "clean", f"Ensign's own database wasn't recorded by its name: {saved}\n{out.getvalue()}"
own_shm = own_db + "-shm"
assert holder(own_shm, 128) == os.getpid(), "the scan made its own run lose its lock on -shm"
scanner.engine.dispose()

# --- 8. The sweep (files ClamAV can't scan whole) reads a copy to the end:
# it isn't "changed while it was swept" because the copy isn't the original.
from ensign_scan import scanner as scanner_mod  # noqa: E402

idle = os.path.join(home, "idle.db")
conn = sqlite3.connect(idle)
conn.execute("CREATE TABLE t (x)")
conn.execute("INSERT INTO t VALUES (zeroblob(200000))")
conn.commit()
conn.close()
owndb.register(idle)   # one of Ensign's own, as far as this run knows; nobody writes to it now


class TooBig(FakeClamd):
    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.INCOMPLETE, f"{label}: Heuristics.Limits.Exceeded.MaxFileSize FOUND",
                           "Heuristics.Limits.Exceeded.MaxFileSize")


saved_slice, saved_user = scanner_mod._SWEEP_SLICE_MAX, scanner_mod.clamscan_user
scanner_mod._SWEEP_SLICE_MAX, scanner_mod.clamscan_user = 65535, (lambda: None)
try:
    big = Scanner(config, clamd=TooBig())
    with contextlib.redirect_stdout(io.StringIO()) as out:
        big.scan_tree(_Path(home))
        big.sweep_huge([home])
    with Session(big.engine) as session:
        row = session.query(FileRecord).filter(FileRecord.filepath == idle).one()
    assert "changed while it was swept" not in (row.last_error or ""), \
        f"the sweep of a copy said it changed: {row.last_error}\n{out.getvalue()}"
    assert "sweeping idle.db" in out.getvalue(), out.getvalue()
    big.engine.dispose()
finally:
    scanner_mod._SWEEP_SLICE_MAX, scanner_mod.clamscan_user = saved_slice, saved_user

held.close()
engine.dispose()
print("All own-database tests passed ✓")

"""Files untouched for a long time that change: recorded, and listed until acknowledged.
Run: python3 tests/status_history_dormant_test.py   (as your normal user)

A file whose content has stayed the same for dormant_after_days (from its
modification time when Ensign first saw that content; default 270) and whose content changes gets a `dormant-changed` line in
the history. At the end of a run each one is explained, if it can be: the
package manager confirms the new content is what the installed package
ships, or Steam's record of the build has exactly this content. Explained
changes are recorded, not listed. Anything else is listed until it's
acknowledged (`acknowledge-changed PATH | --all`), and the scan exits 6.
A check that fails or can't run never counts as an explanation.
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
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

import fakescan  # noqa: E402
from ensign_scan import cli, evidence, history, pkgdb  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import FileRecord, History, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

fakescan.route()

DORMANT = getattr(history, "DORMANT_CHANGED", None)
if DORMANT is None:
    raise AssertionError("there's no dormant-changed event: a long-untouched file changing goes unnoticed")


class FakeClamd:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 2

    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


work = Path(tempfile.mkdtemp())
tree, data = work / "tree", work / "data"
tree.mkdir()
data.mkdir()
cfg = work / "config.toml"
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{tree}"]\n')
config = Config.load(cfg)
DAY = 86400


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


def scan(conf=config) -> Scanner:
    s = Scanner(conf, clamd=FakeClamd())
    quiet(s.scan_tree, tree)
    return s


def aged(path: Path, days: int) -> None:
    t = time.time() - days * DAY
    os.utime(path, (t, t))


def dormant_rows(engine) -> list[History]:
    with Session(engine) as session:
        return session.query(History).filter(History.event == DORMANT).order_by(History.id).all()


def ensign(*argv: str) -> tuple[int, str]:
    sys.argv = ["ensign-scan", "--config", str(cfg), *argv]
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            code = cli.main()
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue() + err.getvalue()


def flat(s: str) -> str:
    return " ".join(s.split())


old, recent, owned = tree / "old.conf", tree / "recent.txt", tree / "owned.so"
for f, days in ((old, 400), (recent, 10), (owned, 500)):
    f.write_bytes(f"original {f.name}".encode())
    aged(f, days)
engine = scan().engine

# --- 1. A long-untouched file that changes is recorded; a recent one isn't --
old.write_bytes(b"edited after more than a year")
recent.write_bytes(b"edited after ten days")
scan()
rows = dormant_rows(engine)
assert [r.path for r in rows] == [str(old)], f"dormant changes recorded: {[r.path for r in rows]}"
assert rows[0].previous_hash and rows[0].content_hash and rows[0].previous_hash != rows[0].content_hash, rows[0]
assert "400 days" in (rows[0].detail or "") or "399 days" in (rows[0].detail or ""), rows[0].detail

# --- 2. Unexplained: listed, and the scan's code is 6 ---------------------------
real_origins = pkgdb.origins
pkgdb.origins = lambda paths: {p: (pkgdb.UNOWNED, None) for p in paths}
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins = real_origins
pending, out = quiet(cli._dormant_section, engine, config)
assert pending, "an unexplained dormant change isn't listed"
assert str(old) in flat(out) and "acknowledge-changed" in out, out
assert cli._exit_code(infected=False, unsaved=False, steam_pending=False, dormant_pending=True) == 6
assert cli._exit_code(infected=False, unsaved=False, steam_pending=True, dormant_pending=True) == 5
assert cli._exit_code(infected=True, unsaved=True, steam_pending=True, dormant_pending=True) == 3
assert cli._exit_code(infected=False, unsaved=True, steam_pending=False, dormant_pending=True) == 1
assert cli._exit_code(infected=False, unsaved=False, steam_pending=False, dormant_pending=False) == 0

# --- 3. Explained by the package manager: recorded, not listed -------------------
owned.write_bytes(b"new version from the package")
scan()
real_answer = evidence.package_answer
pkgdb.origins = lambda paths: {p: ((pkgdb.FROM_PACKAGE, "examplepkg") if p == str(owned) else (pkgdb.UNOWNED, None))
                               for p in paths}
evidence.package_answer = lambda filepath, digest, state: state   # (as if held by root)
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins, evidence.package_answer = real_origins, real_answer
row = [r for r in dormant_rows(engine) if r.path == str(owned)][0]
assert row.acknowledged_at is not None and "examplepkg" in (row.resolution or ""), (row.acknowledged_at, row.resolution)
_, out = quiet(cli._dormant_section, engine, config)
assert str(owned) not in out, "a change the package manager explains was listed"

# --- 4. A check that fails is never an explanation -------------------------------
other = tree / "other.conf"
other.write_bytes(b"original other")
aged(other, 300)
scan()
other.write_bytes(b"changed other")
scan()


def broken(paths):
    raise OSError(5, "Input/output error")


pkgdb.origins = broken
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins = real_origins
row = [r for r in dormant_rows(engine) if r.path == str(other)][0]
assert row.acknowledged_at is None, "a failed check counted as an explanation"
_, out = quiet(cli._dormant_section, engine, config)
assert str(other) in flat(out) and "Input/output error" in flat(out), \
    f"the package check failed this run, and the list didn't say so: {flat(out)}"

# --- 5. acknowledge-changed PATH, then --all -----------------------------------
code, out = ensign("acknowledge-changed", str(old), "--yes")
assert code == 0, (code, out)
_, out = quiet(cli._dormant_section, engine, config)
assert str(old) not in out and str(other) in out, out
code, out = ensign("acknowledge-changed", "--all", "--yes")
assert code == 0, (code, out)
pending, out = quiet(cli._dormant_section, engine, config)
assert not pending and not out.strip(), out
code, out = ensign("acknowledge-changed", str(tree / "never.txt"), "--yes")
assert code == 1 and "nothing listed" in flat(out).lower(), (code, out)

# --- 6. Changed again after another long rest: listed again ----------------------
old.write_bytes(b"settled long ago")   # new content, whose time says it's long settled
aged(old, 400)
scan()
assert len([r for r in dormant_rows(engine) if r.path == str(old)]) == 1, "a change right after another isn't rested"
old.write_bytes(b"edited once more")
scan()
assert len([r for r in dormant_rows(engine) if r.path == str(old)]) == 2
pkgdb.origins = lambda paths: {p: (pkgdb.UNOWNED, None) for p in paths}
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins = real_origins
pending, out = quiet(cli._dormant_section, engine, config)
assert pending and str(old) in out, out

# --- 7. dormant_after_days = 0: still recorded, never listed ---------------------
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{tree}"]\ndormant_after_days = 0\n')
off = Config.load(cfg)
pending, out = quiet(cli._dormant_section, engine, off)
assert not pending and not out.strip(), "dormant_after_days = 0 still listed changes"
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{tree}"]\ndormant_after_days = -1\n')
try:
    Config.load(cfg)
    raise AssertionError("a negative dormant_after_days was accepted")
except ValueError as exc:
    assert "dormant_after_days" in str(exc), exc

# --- 8. A dormant change doesn't make a file "ever flagged" -----------------------
# old.conf was never flagged: it only has dormant-changed lines. Editing it
# again, or purging its record, is churn and writes nothing.
with Session(engine) as session:
    assert session.query(History).filter(History.path == str(old), History.event == DORMANT).count() > 0
old.write_bytes(b"an ordinary edit, days later")
scan()
with Session(engine) as session:
    events = [e for (e,) in session.query(History.event).filter(History.path == str(old))]
assert history.FLAGGED_CHANGED not in events, \
    f"a never-flagged file was treated as flagged because it had a dormant change: {events}"
old.unlink()
quiet(Scanner(config, clamd=FakeClamd()).purge_missing)
with Session(engine) as session:
    events = [e for (e,) in session.query(History.event).filter(History.path == str(old))]
assert history.GONE not in events, f"purging a never-flagged file wrote `gone`: {events}"

# --- 9. "Couldn't compare" this run is asked again next run -------------------------
# (pacman busy, say): said meanwhile, and explained once the package manager can.
later = tree / "later.conf"
later.write_bytes(b"original later")
aged(later, 300)
scan()
later.write_bytes(b"from a package update")
scan()
pkgdb.origins = lambda paths: {p: (pkgdb.OWNED, "examplepkg") for p in paths}
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins = real_origins
row = [r for r in dormant_rows(engine) if r.path == str(later)][0]
assert row.acknowledged_at is None and "couldn't be compared" in (row.resolution or ""), row.resolution
pkgdb.origins = lambda paths: {p: (pkgdb.FROM_PACKAGE, "examplepkg") for p in paths}
evidence.package_answer = lambda filepath, digest, state: state
try:
    quiet(history.explain_dormant, engine)
finally:
    pkgdb.origins, evidence.package_answer = real_origins, real_answer
row = [r for r in dormant_rows(engine) if r.path == str(later)][0]
assert row.acknowledged_at is not None, \
    f"a dormant change the package manager couldn't compare once was never asked about again: {row.resolution}"

# --- 10. A line whose detail can't be read is listed, not hidden ---------------------
odd = tree / "odd.conf"
odd.write_bytes(b"original odd")
aged(odd, 300)
scan()
odd.write_bytes(b"changed odd")
scan()
with Session(engine) as session:
    row = session.query(History).filter(History.path == str(odd), History.event == DORMANT).one()
    row.detail = "something Ensign doesn't write"
    session.commit()
pending, out = quiet(cli._dormant_section, engine, config)
assert str(odd) in flat(out), "a dormant change whose detail couldn't be read was hidden from the list"

# --- 11. Steam's check failing for one file: said on that file ---------------------
from ensign_scan import steam  # noqa: E402

game = tree / "steamapps" / "common" / "Example Game" / "game.dll"
game.parent.mkdir(parents=True)
game.write_bytes(b"original game")
aged(game, 300)
scan()
game.write_bytes(b"changed game")
scan()
real_check = steam.check


def steam_broken(records, path, digest):
    raise OSError(5, "Input/output error")


steam.check = steam_broken
pkgdb.origins = lambda paths: {p: (pkgdb.UNOWNED, None) for p in paths}
try:
    quiet(history.explain_dormant, engine)
finally:
    steam.check, pkgdb.origins = real_check, real_origins
row = [r for r in dormant_rows(engine) if r.path == str(game)][0]
assert row.acknowledged_at is None and "Steam" in (row.resolution or "") and "Input/output" in row.resolution, \
    f"Steam's check failed for this file, and nothing said so: {row.resolution}"

# --- 12. Renewing a file's time doesn't renew its rest ------------------------------
# touch it, let a scan record the fresh time (same content), then change it.
sly = tree / "sly.conf"
sly.write_bytes(b"original sly")
aged(sly, 400)
scan()
os.utime(sly)          # the time renewed, the content the same
scan()
sly.write_bytes(b"changed after the time was renewed")
scan()
assert [r for r in dormant_rows(engine) if r.path == str(sly)], \
    "renewing a file's time, then changing it after a scan, hid a change after a long rest"


def since(path: Path) -> int | None:
    with Session(engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).one()
        return getattr(record, "content_since_ns", "no such column")


# --- 13. A new file changed soon after isn't rested --------------------------------
young = tree / "young.conf"
young.write_bytes(b"new")
scan()
young.write_bytes(b"changed the same day")
scan()
assert not [r for r in dormant_rows(engine) if r.path == str(young)]

# --- 14. A time in the future counts as now -------------------------------------------
future = tree / "future.conf"
future.write_bytes(b"from the future")
t = time.time() + 3650 * DAY
os.utime(future, (t, t))
scan()
recorded = since(future)
assert isinstance(recorded, int) and recorded <= time.time_ns(), f"content_since in the future: {recorded}"
future.write_bytes(b"changed")
os.utime(future, (t, t))
scan()
recorded = since(future)
assert isinstance(recorded, int) and recorded <= time.time_ns(), f"content_since in the future: {recorded}"

# --- 15. An older database starts from the stored modification time ----------------
import sqlite3  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    db_path = Path(d, "ensign.db")
    make_engine(f"sqlite:///{db_path}").dispose()
    conn = sqlite3.connect(db_path)
    columns = [r[1] for r in conn.execute("PRAGMA table_info(files)")]
    conn.execute("ALTER TABLE files RENAME TO files_new")
    keep = [c for c in columns if c != "content_since_ns"]
    conn.execute(f"CREATE TABLE files AS SELECT {', '.join(keep)} FROM files_new WHERE 0")
    conn.execute("DROP TABLE files_new")
    conn.execute("INSERT INTO files (filepath, filename, file_hash, mtime_ns, scan_status) "
                 "VALUES ('/home/alice/a.conf', 'a.conf', 'ab', 1700000000000000000, 'clean')")
    conn.execute("PRAGMA user_version = 7")
    conn.commit()
    conn.close()
    make_engine(f"sqlite:///{db_path}").dispose()
    conn = sqlite3.connect(db_path)
    try:
        got = conn.execute("SELECT content_since_ns FROM files WHERE filepath = '/home/alice/a.conf'").fetchone()
    except sqlite3.OperationalError as exc:
        got = str(exc)
    conn.close()
    assert got == (1700000000000000000,), f"an older record didn't start from its stored modification time: {got}"

print("All dormant change tests passed ✓")

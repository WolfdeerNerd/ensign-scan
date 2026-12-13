"""Per-file status history (history.py): what's recorded, and what never is.
Run: python3 tests/status_history_test.py   (as your normal user)

Only what matters is recorded: a file becoming flagged or unflagged, any
change to a file that was ever flagged, a flagged file moved or copied
(matched by content), and a flagged file's record purged. Ordinary churn
(new clean files, clean files changing) writes nothing, so a machine that
moves a million files doesn't grow the database by a million rows.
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
import shutil  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

import fakescan  # noqa: E402
from ensign_scan import allowlist, db, history, models  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

fakescan.route()  # clamscan's verdicts come from the fake clamd below

History = getattr(models, "History", None)
if History is None:
    raise AssertionError("there's no history table: a file's past verdicts aren't kept anywhere")
try:
    from ensign_scan import history
except ImportError:
    raise AssertionError("there's no history module to record events") from None


class FakeClamd:
    """Flags content containing EVIL as Test.Evil."""
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 2

    def scan_fd(self, fd, label=""):
        if b"EVIL" in os.pread(fd, 1 << 20, 0):
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


def rows(engine, path=None) -> list:
    with Session(engine) as session:
        q = session.query(History)
        if path is not None:
            q = q.filter(History.path == str(path))
        return [(r.event, r.path, r.status_before, r.status_after, r.content_hash, r.previous_hash,
                 r.other_path, r.signature) for r in q.order_by(History.id)]


def status(engine, path) -> str | None:
    with Session(engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
        return record.scan_status if record else None


work = Path(tempfile.mkdtemp())
tree, data = work / "tree", work / "data"
(tree / "a").mkdir(parents=True)
(tree / "b").mkdir()
data.mkdir()
config = Config(db_url=f"sqlite:///{data}/system.db", log_file=data / "e.txt", max_workers=2)


def scan(also_purge: bool = False) -> Scanner:
    s = Scanner(config, clamd=FakeClamd())   # a fresh Scanner per run, like the CLI
    quiet(s.scan_tree, tree)
    if also_purge:
        quiet(s.purge_missing)
    return s


evil = tree / "a" / "tool.bin"
evil.write_bytes(b"some EVIL bytes")
for n in range(5):
    (tree / "a" / f"clean{n}.txt").write_bytes(f"ordinary file {n}".encode())

# --- 1. A first scan records the hit, and nothing for clean files ----------
engine = scan().engine
got = rows(engine)
assert [r[0] for r in got] == ["status"] and got[0][1] == str(evil), got
assert got[0][2] is None and got[0][3] == "infected" and got[0][7] == "Test.Evil", got
assert len(got[0][4]) == 64, f"the content's hash isn't kept: {got[0][4]!r}"

# --- 2. Churn writes nothing: clean files changed, new clean files, a rescan -
for n in range(5):
    (tree / "a" / f"clean{n}.txt").write_bytes(f"edited file {n}".encode())
(tree / "b" / "new.txt").write_bytes(b"a new clean file")
scan()
assert len(rows(engine)) == 1, f"ordinary churn wrote history: {rows(engine)}"

# --- 3. Any change to a file that was ever flagged --------------------------
before = rows(engine)[0][4]
evil.write_bytes(b"cleaned up")
scan()
last = rows(engine)[-1]
assert last[0] == "flagged-changed" and last[2] == "infected" and last[3] == "clean", last
assert last[5] == before and last[4] != before, f"old and new content aren't both kept: {last}"
evil.write_bytes(b"cleaned up, and edited again")
scan()
assert rows(engine)[-1][0] == "flagged-changed", "a later change to a once-flagged file wasn't recorded"
count = len(rows(engine))
scan()   # unchanged: nothing
assert len(rows(engine)) == count, "a rescan with the same verdict wrote history"

# --- 4. Allowing it is a status change ---------------------------------------
other = tree / "a" / "other.bin"
other.write_bytes(b"other EVIL content")
scan()
quiet(allowlist.allow, engine, str(other), lambda prompt: True)
last = rows(engine, other)[-1]
assert last[0] == "status" and last[2] == "infected" and last[3] == "allowed", rows(engine, other)

# --- 5. Moves and copies of flagged content, matched by its hash ------------
moved_from, moved_to = tree / "a" / "mover.bin", tree / "b" / "mover.bin"
moved_from.write_bytes(b"EVIL that moves")
scan()
shutil.move(moved_from, moved_to)
scan()
got = rows(engine, moved_to)
assert got and got[0][0] == "moved" and got[0][6] == str(moved_from), \
    f"a flagged file moved to another folder lost its past: {got}"
copied = tree / "b" / "copy-of-other.bin"
shutil.copy(other, copied)
scan()
got = rows(engine, copied)
assert got and got[0][0] == "copied" and got[0][6] == str(other), f"a copy of flagged content: {got}"
plain_from, plain_to = tree / "a" / "clean0.txt", tree / "b" / "clean0.txt"
shutil.move(plain_from, plain_to)
count = len(rows(engine))
scan()
assert len(rows(engine)) == count, "a clean file moved wrote history"

# --- 6. Purge keeps a flagged file's history, and adds "gone"; nothing for clean
count = len(rows(engine))
scan(also_purge=True)
gone = [r for r in rows(engine) if r[0] == "gone"]
assert [r[1] for r in gone] == [str(moved_from)], f"purge: {gone}"
assert rows(engine, moved_from)[0][0] == "status", "a purged file's past was deleted"
assert len(rows(engine)) == count + 1, rows(engine)[count:]

# --- 7. A verdict isn't saved without its history -------------------------------
target = tree / "a" / "fresh.bin"
target.write_bytes(b"fresh EVIL")
saved_observe = history.observe


def broken(*args, **kwargs):
    raise OSError(28, "No space left on device")


history.observe = broken
try:
    _s, out = quiet(Scanner(config, clamd=FakeClamd()).scan_tree, tree)
finally:
    history.observe = saved_observe
assert status(engine, target) is None, \
    f"a verdict was saved though its history couldn't be: {status(engine, target)}"
assert "fresh.bin" in out, "the result that couldn't be saved wasn't reported"
scan()
assert status(engine, target) == "infected" and rows(engine, target), "the next run didn't save it"

# --- 8. Hostile names are kept exactly ------------------------------------------
hostile = tree / "b" / os.fsdecode(b"\x1b[31mred\xe2\x80\xaeexe.\xff\xfe")
hostile.write_bytes(b"hostile EVIL")
scan()
assert rows(engine, hostile) and rows(engine, hostile)[0][1] == str(hostile), "a hostile name changed in history"

# --- 9. Past hits are copied in once, at the upgrade ---------------------------
with engine.begin() as conn:
    conn.execute(text("DELETE FROM history"))
    conn.execute(text("PRAGMA user_version = 6"))
engine.dispose()
for _ in range(2):
    e = db.make_engine(config.db_url)
    got = rows(e)
    e.dispose()
paths = sorted(r[1] for r in got)
with Session(db.make_engine(config.db_url)) as session:
    flagged = session.execute(text("SELECT count(*) FROM findings")).scalar()
assert len(got) == flagged and flagged >= 4, f"import: {len(got)} rows for {flagged} findings"
assert len(set(paths)) == len(paths), f"past hits were copied in twice: {paths}"
assert all(r[0] == "status" and r[3] in ("infected", "allowed") for r in got), got
with Session(db.make_engine(config.db_url)) as session:
    details = [d for (d,) in session.execute(text("SELECT detail FROM history"))]
assert all(d and "before history was kept" in d for d in details), details

# --- 10. Growth: a hundred thousand ordinary events write nothing ------------
e = db.make_engine(config.db_url)
with Session(e) as session:
    count = session.query(History).count()
    for n in range(100_000):
        h = f"{n:064x}"
        history.observe(session, f"/home/alice/moved/{n}.txt", created=True, status_before=None,
                        status_after="clean", hash_before=None, hash_after=h)
        history.observe(session, f"/home/alice/edited/{n}.txt", created=False, status_before="clean",
                        status_after="clean", hash_before=h, hash_after=h[::-1])
    session.commit()
    assert session.query(History).count() == count, "ordinary churn wrote history rows"
e.dispose()

# --- 11. A copy whose original can't be checked isn't recorded as a move -------
# "Moved" says the flagged original is gone; a folder that can't be entered
# hides whether it is.
locked_dir = Path(tempfile.mkdtemp()) / "locked"
locked_dir.mkdir()
original = locked_dir / "payload.bin"
original.write_bytes(b"x")
copy = locked_dir.parent / "copy.bin"
copy.write_bytes(b"x")
h = "ab" * 32
e = db.make_engine(config.db_url)
with Session(e) as session:
    history.observe(session, str(original), created=True, status_before=None, status_after="infected",
                    hash_before=None, hash_after=h, signature="Win.Test.EICAR_HDB-1")
    session.commit()
    locked_dir.chmod(0)
    try:
        row = history.observe(session, str(copy), created=True,
                              status_before=None, status_after="infected", hash_before=None,
                              hash_after=h, signature="Win.Test.EICAR_HDB-1")
    finally:
        locked_dir.chmod(0o755)
    assert row is not None and row.event != "moved", \
        f"a copy whose original couldn't be checked was recorded as a move: {row.event if row else None}"
    assert row.event == "copied" and "couldn't be checked" in (row.detail or ""), (row.event, row.detail)
    # the original gone for real, the copy still there: copied from the copy
    original.unlink()
    row = history.observe(session, str(locked_dir.parent / "third.bin"), created=True, status_before=None,
                          status_after="infected", hash_before=None, hash_after=h,
                          signature="Win.Test.EICAR_HDB-1")
    assert (row.event, row.other_path) == ("copied", str(copy)), (row.event, row.other_path)
    # every earlier path gone: a move
    copy.unlink()
    row = history.observe(session, str(locked_dir.parent / "fourth.bin"), created=True, status_before=None,
                          status_after="infected", hash_before=None, hash_after=h,
                          signature="Win.Test.EICAR_HDB-1")
    assert row.event == "moved" and not row.detail, (row.event, row.detail)
e.dispose()

print("All history tests passed ✓")

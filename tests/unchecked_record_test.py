"""A file that couldn't be checked this run never keeps an older "clean".

Checked here:

  * a file whose stat() fails (not because it's gone: a symlink loop, say),
    or that isn't a regular file any more (a FIFO), is recorded as an error
    and said on screen, instead of keeping the verdict an earlier scan gave
    its old content;
  * a clamscan result that couldn't be recorded is kept for the end of the
    run (Scanner.unsaved) and said, as other unsaved results are;
  * every file of a clamscan batch that failed as a whole is recorded as
    an error and said.

Runs anywhere: clamd is a stand-in that flags content containing "EVIL".

    python3 tests/unchecked_record_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd


class FakeClamd:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def version_string(self):
        return "ClamAV 1.5.4/27000"

    def max_threads(self):
        return 4

    def scan_fd(self, fd, label=""):
        data = os.pread(fd, 1 << 20, 0)
        if b"EVIL" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


def status(engine, path) -> str | None:
    with Session(engine) as session:
        row = session.query(FileRecord.scan_status).filter(FileRecord.filepath == str(path)).first()
    return row[0] if row else None


with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)

    def scanner() -> Scanner:
        return Scanner(config, clamd=FakeClamd())   # a fresh one per run, like the CLI

    # --- stat() fails: no earlier "clean" stands --------------------------------------------------
    looped = tree / "notes.txt"
    looped.write_bytes(b"ordinary text")
    s = scanner()
    quiet(s.scan_tree, tree)
    assert status(s.engine, looped) == ScanStatus.CLEAN.value
    looped.unlink()
    looped.symlink_to(looped.name)   # a symlink to itself: stat() fails with ELOOP, and it isn't gone
    s = scanner()
    _, said = quiet(s.scan_tree, tree)
    assert status(s.engine, looped) == ScanStatus.ERROR.value, \
        f"a file that couldn't be looked at kept its earlier verdict: {status(s.engine, looped)}"
    assert "notes.txt" in said and "not read" in said, f"and it's said on screen: {said}"
    looped.unlink()

    # Something that isn't a regular file now (a FIFO, say) where a scanned file was: not scanned,
    # and not left with the file's verdict either. One that never had a record adds nothing.
    piped = tree / "readme.txt"
    piped.write_bytes(b"ordinary text")
    s = scanner()
    quiet(s.scan_tree, tree)
    piped.unlink()
    os.mkfifo(piped)
    os.mkfifo(tree / "always-a-pipe")
    s = scanner()
    _, said = quiet(s.scan_tree, tree)
    assert status(s.engine, piped) == ScanStatus.ERROR.value, \
        f"a FIFO where a file was kept the file's verdict: {status(s.engine, piped)}"
    assert "readme.txt" in said and "isn't a regular file now" in said, said
    assert status(s.engine, tree / "always-a-pipe") is None, "nothing recorded for what was never a file"
    piped.unlink()
    (tree / "always-a-pipe").unlink()
    print("stat failure test passed ✓")

    # --- a result that couldn't be recorded: kept for the end of the run, and said ----------------
    target = tree / "plugin.dll"
    target.write_bytes(b"first content")
    s = scanner()
    quiet(s.scan_tree, tree)
    target.write_bytes(b"changed content, now EVIL")
    s = scanner()
    real_finish = Scanner._finish

    def refusing(self, path, *args, **kwargs):
        if Path(path) == target:
            raise RuntimeError("database refused the write")
        return real_finish(self, path, *args, **kwargs)

    Scanner._finish = refusing
    try:
        _, said = quiet(s.scan_tree, tree)
    finally:
        Scanner._finish = real_finish
    assert [u.path for u in s.unsaved] == [str(target)], f"not kept for the end of the run: {s.unsaved}"
    assert "plugin.dll" in said and "FOUND" in said, f"an unsaved hit is said at once: {said}"
    print("unrecorded result test passed ✓")

    # --- a clamscan batch that failed as a whole: every file of it is said ------------------------
    target.write_bytes(b"changed again, EVIL")
    s = scanner()
    real_batch = Scanner._clamscan_batch

    def failing(self, batch, *args, **kwargs):   # a fault in the batch code itself, before any result
        raise RuntimeError("the batch failed")

    Scanner._clamscan_batch = failing
    try:
        _, said = quiet(s.scan_tree, tree)
    finally:
        Scanner._clamscan_batch = real_batch
    assert status(s.engine, target) == ScanStatus.ERROR.value, \
        f"a failed batch's file kept its earlier verdict: {status(s.engine, target)}"
    assert "plugin.dll" in said, f"and it's said on screen: {said}"
    s.engine.dispose()
    print("failed batch test passed ✓")

print("\nAll unchecked record tests passed ✓")

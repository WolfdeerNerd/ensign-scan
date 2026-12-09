"""What a file is by its first bytes (filekind.py), as the scan records it.

Checked here:

  * the kinds: Windows and Linux programs, scripts, zips, and none of
    these; an empty file is none of these;
  * a scan records each file's kind, read from the same open file it
    hashes, including a file queued for clamscan (too large for clamd);
  * a file whose first bytes couldn't be read gets no kind (unknown), never
    "none of these";
  * the upgrade to data version 4 has Steam Workshop files scanned again on
    the next run (so their kind gets recorded), and nothing else.

Runs anywhere: clamd is a stand-in.

    python3 tests/filekind_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import filekind, secrets  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import DATA_VERSION, make_engine  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd

# --- the kinds ------------------------------------------------------------------------------------
for head, expected in {b"MZ\x90\x00": filekind.PROGRAM, b"\x7fELF\x02": filekind.PROGRAM,
                       b"#!/bin/sh": filekind.SCRIPT, b"PK\x03\x04": filekind.ZIP,
                       b"PK\x05\x06": filekind.ZIP, b"PK\x07\x08": filekind.NONE,
                       b"\x7fEL": filekind.NONE, b"M": filekind.NONE, b"": filekind.NONE,
                       b"plain text": filekind.NONE, b"#comment": filekind.NONE}.items():
    assert filekind.kind(head) == expected, (head, filekind.kind(head))
print("kinds test passed ✓")


class FakeClamd:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 4

    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


def kinds(engine) -> dict[str, str | None]:
    with Session(engine) as session:
        return {Path(p).name: k for p, k in session.query(FileRecord.filepath, FileRecord.file_kind)}


# --- what a scan records ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    files = {"texture.dat": b"MZ\x90\x00 a Windows program, named like data",
             "game": b"\x7fELF a Linux program, no extension",
             "setup.txt": b"#!/bin/sh\necho a script named like text",
             "level.pak": b"PK\x03\x04 a zip named like a game's archive",
             "notes.txt": b"just notes", "one": b"M"}
    for name, data in files.items():
        (tree / name).write_bytes(data)
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    s = Scanner(config, clamd=FakeClamd())
    quiet(s.scan_tree, tree)
    assert kinds(s.engine) == {"texture.dat": filekind.PROGRAM, "game": filekind.PROGRAM,
                               "setup.txt": filekind.SCRIPT, "level.pak": filekind.ZIP,
                               "notes.txt": filekind.NONE, "one": filekind.NONE}, kinds(s.engine)

    # Its first bytes unreadable when they're read: unknown, not "none of these".
    real_pread = os.pread

    def failing_pread(fd, n, offset):
        if offset == 0 and n == max(secrets.HEADER_BYTES, filekind.HEAD_BYTES):
            raise OSError(5, "Input/output error")
        return real_pread(fd, n, offset)
    (tree / "texture.dat").write_bytes(b"MZ\x90\x00 changed, so it's scanned again")
    os.pread = failing_pread
    try:
        quiet(s.scan_tree, tree)
    finally:
        os.pread = real_pread
    assert kinds(s.engine)["texture.dat"] is None, kinds(s.engine)
    assert kinds(s.engine)["game"] == filekind.PROGRAM, "unchanged files keep theirs"

    # Queued for clamscan with its kind, read from the same open file.
    queued = []

    def capture(item):
        queued.append(item)
        os.close(item.fd)
        item.fd = -1
    s._queue = capture
    (tree / "game").write_bytes(b"\x7fELF a Linux program, no extension, changed")
    quiet(s._process_file, tree / "game")
    assert [(q.path.name, q.kind) for q in queued] == [("game", filekind.PROGRAM)], queued
    s.engine.dispose()
print("scan records kinds test passed ✓")


# --- the upgrade: Workshop files are scanned again, once ------------------------------------------
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "system.db")
    engine = make_engine(f"sqlite:///{path}")
    workshop = "/home/USER/.local/share/Steam/steamapps/workshop/content/100/2000/mod.dat"
    with Session(engine) as session:
        for p in (workshop, "/home/USER/.local/share/Steam/steamapps/common/Example Game/game.exe",
                  "/home/USER/notes.txt"):
            session.add(FileRecord(filepath=p, filename=Path(p).name, file_hash="aa", ctime_ns=123))
        session.commit()
    engine.dispose()
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 3")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        ctimes = {p: c for p, c in session.query(FileRecord.filepath, FileRecord.ctime_ns)}
    assert ctimes[workshop] is None and sorted(c for c in ctimes.values() if c) == [123, 123], ctimes
    engine.dispose()
    raw = sqlite3.connect(path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == DATA_VERSION == 6
    raw.execute("UPDATE files SET ctime_ns = 5")
    raw.commit()
    raw.close()
    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        assert {c for (c,) in session.query(FileRecord.ctime_ns)} == {5}, "once"
    engine.dispose()
print("upgrade test passed ✓")

print("\nAll file kind tests passed ✓")

"""How the status history is shown, and the package list's upgrade.
Run: python3 tests/history_display_test.py   (as your normal user)

1. Every stored value printed from a history line is escaped, the event's
   name too (a tampered database can't put terminal codes on screen).
2. triage's "Past verdicts" shows what a package or dormant event found
   (its detail), and whether a dormant change is still listed.
3. A database made before package_checks had its `new` column gets it.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from ensign_scan import history, triage  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import History  # noqa: E402

# --- 1. The event's name is escaped like everything else -------------------------
row = History(event="status\x1b[2J\x1b]0;owned\x07", path="/home/alice/x", status_before=None,
              status_after="infected", content_hash="")
line = history._line(row)
assert "\x1b" not in line and "\x07" not in line, f"a stored event name reached the screen raw: {line!r}"

# --- 2. triage shows a package event's detail, and a dormant change's state --------
res = SimpleNamespace(path="/usr/bin/tool", status_history_error=None)   # what _show_past reads
res.status_history = [
    {"at": "2026-12-01T10:00:00+00:00", "event": "package-modified", "path": "/usr/bin/tool",
     "other_path": None, "status_before": None, "status_after": None, "signature": None,
     "detail": "differs from what pkg-a installed: Checksum mismatch", "resolution": None,
     "acknowledged": False},
    {"at": "2026-11-01T10:00:00+00:00", "event": "dormant-changed", "path": "/usr/bin/tool",
     "other_path": None, "status_before": None, "status_after": None, "signature": None,
     "detail": "untouched for 400 days before this change",
     "resolution": "not explained: no package owns it", "acknowledged": False},
]
with contextlib.redirect_stdout(io.StringIO()) as buf:
    triage._show_past(res)
out = " ".join(buf.getvalue().split())
assert "pkg-a" in out and "Checksum mismatch" in out, f"triage left out what the package check found: {out}"
assert "listed until acknowledged" in out and "no package owns it" in out, out
res.status_history = []
with contextlib.redirect_stdout(io.StringIO()) as buf:
    triage._show_past(res)
assert "flagged files' events only" not in buf.getvalue(), buf.getvalue()

# --- 3. An older package_checks table gets its `new` column ----------------------
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "ensign.db")
    make_engine(f"sqlite:///{path}").dispose()
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE package_checks")
    conn.execute("CREATE TABLE package_checks (id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, "
                 "content_hash VARCHAR NOT NULL, added_at DATETIME NOT NULL)")
    conn.execute("INSERT INTO package_checks (path, content_hash, added_at) "
                 "VALUES ('/usr/bin/tool', 'ab', '2026-12-01 00:00:00')")
    conn.commit()
    conn.close()
    make_engine(f"sqlite:///{path}").dispose()
    conn = sqlite3.connect(path)
    columns = {r[1] for r in conn.execute("PRAGMA table_info(package_checks)")}
    kept = conn.execute("SELECT path, new FROM package_checks").fetchall()
    conn.close()
    assert "new" in columns, columns
    assert kept == [("/usr/bin/tool", 0)], kept

print("All history display tests passed ✓")

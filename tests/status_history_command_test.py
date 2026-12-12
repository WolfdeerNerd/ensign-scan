"""Reading the status history: `ensign-scan history`, and triage's section.
Run: python3 tests/status_history_command_test.py   (as your normal user)

`history PATH` shows one file's events (and moves or copies from or to
it); `history` on its own shows what happened across files, with counts
per signature and per file, filtered by date, event and signature. Both
take --json. Triage shows the file's past verdicts too. A path with no
history says what that means: not recorded, never "never flagged".
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy import text  # noqa: E402

import fakescan  # noqa: E402
from ensign_scan import cli  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

fakescan.route()


class FakeClamd:
    """Flags content containing EVIL as Test.Evil, and BAD as Test.Bad."""
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 2

    def ping(self):
        return False   # triage answers from the record

    def scan_fd(self, fd, label=""):
        data = os.pread(fd, 1 << 20, 0)
        if b"EVIL" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        if b"BAD" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Bad FOUND", "Test.Bad")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def ensign(*argv: str, stdout_only: bool = False) -> tuple[int, str]:
    sys.argv = ["ensign-scan", "--config", str(cfg), *argv]
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            code = cli.main()
        except SystemExit as exc:
            code = exc.code
    text_out = out.getvalue() if stdout_only else out.getvalue() + err.getvalue()
    return code, text_out


def flat(s: str) -> str:
    return " ".join(s.split())


work = Path(tempfile.mkdtemp())
tree, data = work / "tree", work / "data"
(tree / "a").mkdir(parents=True)
(tree / "b").mkdir()
data.mkdir()
cfg = work / "config.toml"
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{tree}"]\n')
config = Config.load(cfg)


def scan() -> None:
    with contextlib.redirect_stdout(io.StringIO()):
        Scanner(config, clamd=FakeClamd()).scan_tree(tree)


evil, other, mover = tree / "a" / "tool.bin", tree / "a" / "other.bin", tree / "a" / "mover.bin"
evil.write_bytes(b"some EVIL bytes")
other.write_bytes(b"BAD stuff")
mover.write_bytes(b"EVIL that moves")
(tree / "a" / "plain.txt").write_bytes(b"nothing to see")
scan()
evil.write_bytes(b"cleaned up")
moved = tree / "b" / "mover.bin"
shutil.move(mover, moved)
scan()

# --- 1. One file's history, newest first -----------------------------------
code, out = ensign("history", str(evil))
assert code == 0, (code, out)
o = flat(out)
assert "flagged-changed" in o and "infected → clean" in o and "Test.Evil" in o, out
assert "→ infected" in o and o.index("flagged-changed") < o.index("→ infected"), f"not newest first: {out}"

# --- 2. A move shows at both ends ------------------------------------------
code, out = ensign("history", str(moved))
assert "moved" in out and str(mover) in flat(out), out
code, out = ensign("history", str(mover))
assert "moved" in out and str(moved) in flat(out), f"the old path doesn't say where it went: {out}"

# --- 3. A path with nothing recorded says what that means ------------------
code, out = ensign("history", str(tree / "a" / "plain.txt"))
assert code == 0, (code, out)
o = flat(out)
assert "Nothing recorded" in o and "never flagged" not in o.replace("not that it was never flagged", ""), out
code, out = ensign("history", str(work / "nowhere.bin"))
assert "Ensign has no record of this path" in flat(out), out

# --- 4. Across files, with counts per signature and per file ----------------
code, out = ensign("history")
assert code == 0, (code, out)
o = flat(out)
assert "Test.Evil" in o and "Test.Bad" in o and str(other) in o, out
assert "By signature" in o and "By file" in o, out
code, out = ensign("history", "--signature", "Test.Bad")
o = flat(out)
assert "Test.Bad" in o and str(evil) not in o, out
code, out = ensign("history", "--event", "moved")
o = flat(out)
assert "moved" in o and "flagged-changed" not in o, out
tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%d")
code, out = ensign("history", "--since", tomorrow)
assert "No events" in flat(out), out
code, out = ensign("history", "--since", "yesterday")
assert code == 2 and "YYYY-MM-DD" in out, (code, out)
code, out = ensign("history", "--event", "everything")
assert code == 2 and "flagged-changed" in out, (code, out)

# --- 5. JSON: only JSON on stdout, all the fields ----------------------------
code, out = ensign("history", str(evil), "--json", stdout_only=True)
got = json.loads(out)
assert got[0]["schema"] == "ensign.history/1" and got[0]["path"] == str(evil), got
events = got[0]["events"]
assert {"at", "event", "path", "other_path", "status_before", "status_after", "content_hash",
        "previous_hash", "engine", "signature", "detail"} <= set(events[0]), events[0]
assert events[0]["event"] == "flagged-changed", events
code, out = ensign("history", "--json", stdout_only=True)
got = json.loads(out)
assert got["by_signature"]["Test.Evil"] >= 2 and got["by_signature"]["Test.Bad"] == 1, got
assert got["by_path"][str(other)] == 1, got

# --- 6. --read-only works with it -----------------------------------------
code, out = ensign("history", str(evil), "--read-only")
assert code == 0 and "flagged-changed" in out, (code, out)

# --- 7. Triage shows the file's past verdicts ----------------------------------
code, out = ensign("triage", str(evil))
o = flat(out)
assert "Past verdicts" in o and "flagged-changed" in o, out
code, out = ensign("triage", str(evil), "--json", stdout_only=True)
got = json.loads(out)
assert got[0]["status_history"] and got[0]["status_history"][0]["event"] == "flagged-changed", got[0].get("status_history")

# --- 8. Diagnostics counts it, with no paths ---------------------------------
code, out = ensign("diagnostics")
o = flat(out)
assert "history events: " in o.lower() and str(tree) not in o, out

# --- 9. A history that can't be read says so -----------------------------------
from ensign_scan import history  # noqa: E402

real_for_path = history.for_path


def unreadable(session, path):
    raise sqlite3.OperationalError("database disk image is malformed")


import sqlite3  # noqa: E402
history.for_path = unreadable
try:
    code, out = ensign("history", str(evil))
    assert code == 1 and "couldn't be read" in flat(out), (code, out)
    assert "Nothing recorded" not in flat(out), "an unreadable history read as an empty one"
    code, out = ensign("triage", str(evil))
    assert "the history couldn't be read" in flat(out) and "nothing recorded" not in flat(out), out
finally:
    history.for_path = real_for_path
_ = text

print("All status history command tests passed ✓")

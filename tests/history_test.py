"""Command history files: split into commands (shellhist.py), and triage's
History section.

Checked here:

  * bash (with and without timestamps), zsh (plain and extended) and fish
    history split into commands, covering every byte; which splits are
    exact; each command's text without the format's markers;
  * triage of a flagged history file shows the commands the signature
    matched in, with the time the file records, the signature's own text
    broken and credentials masked, and what to do; plain history says its
    command edges are a guess; a file changed since it was hashed gets no
    History section;
  * the JSON has it too.

Runs anywhere: clamd is a stand-in.

    python3 tests/history_test.py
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
from datetime import datetime, timezone  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import shellhist, triage  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd

TOKEN = "ghp_" + "A1b2C3d4" * 5


def texts(data: bytes) -> list[bytes]:
    split = shellhist.split(data)
    assert b"".join(data[c.start:c.end] for c in split.commands) == data, "every byte, in order"
    return [shellhist.text(data, c) for c in split.commands]


# --- splitting --------------------------------------------------------------------------------------
bash = b"#1794801758\npython check.py\n#1794829061\nfor s in a b; do\n  echo $s\ndone\n#1794839047\nls\n"
assert texts(bash) == [b"python check.py", b"for s in a b; do\n  echo $s\ndone", b"ls"]
split = shellhist.split(bash)
assert split.exact and split.form == "bash, with timestamps" and split.commands[1].when == 1794829061
assert shellhist.containing(split, bash.index(b"echo")).when == 1794829061

plain = b"ls\necho a \\\n  b\npwd\n"
split = shellhist.split(plain)
assert texts(plain) == [b"ls", b"echo a \\\n  b", b"pwd"] and not split.exact, split
assert all(c.when is None for c in split.commands)

zsh = b": 1700000000:0;ls\n: 1700000001:3;echo a \\\n  b\n: 1700000002:0;pwd\n"
split = shellhist.split(zsh)
assert texts(zsh) == [b"ls", b"echo a \\\n  b", b"pwd"] and split.exact and split.form == "zsh, extended"
assert [c.when for c in split.commands] == [1700000000, 1700000001, 1700000002]

fish = b"- cmd: ls\n  when: 1700000000\n- cmd: cd ~/x\n  when: 1700000001\n  paths:\n    - ~/x\n"
split = shellhist.split(fish)
assert texts(fish) == [b"ls", b"cd ~/x"] and split.exact and [c.when for c in split.commands] == [
    1700000000, 1700000001], split
assert shellhist.is_history("/home/USER/.bash_history") and not shellhist.is_history("/home/USER/notes.txt")
print("splitting test passed ✓")


# --- triage -----------------------------------------------------------------------------------------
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
        if b"EVIL" in data and b".SaveToFile(" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Downloader FOUND", "Test.Downloader")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "home")
    tree.mkdir()
    history = tree / ".bash_history"
    history.write_text(f"#1794801758\npython check.py\n#1794829061\n"
                       f"for s in 'EVIL' '.SaveToFile('; do grep -cF \"$s\" notes.txt; done # {TOKEN}\n"
                       f"#1794839047\nls\n")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    s = Scanner(config, clamd=FakeClamd())
    quiet(s.scan_tree, tree)
    db = Path(d, "clamav")
    db.mkdir()
    (db / "local.ldb").write_text("Test.Downloader;Engine:51-255,Target:0;0&1;"
                                  f"{b'EVIL'.hex()};{b'.SaveToFile('.hex()}\n")
    s._rules_db_dir = lambda: db

    res, out = quiet(triage.triage, s, str(history))
    h = res.history
    assert h is not None and h["exact"] and h["form"] == "bash, with timestamps", h
    [command] = h["commands"]
    when = datetime.fromtimestamp(1794829061, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    assert command["when"] == when and command["parts"] == [0, 1], command
    # The signature's own text is broken, and the token masked: a copy of this is safe.
    assert "EV·IL" in command["command"] and ".SaveT·oFile(" in command["command"], command
    assert TOKEN not in command["command"] and "ghp_…" in command["command"], command
    assert any("command history file" in r for r in res.reasons), res.reasons
    shown_text = quiet(triage.show, res)[1]
    flat = " ".join(shown_text.split())
    assert "History: a command history file: it records commands, it doesn't run them." in flat, flat
    assert f"run {when}" in flat and "EV·IL" in flat and TOKEN not in shown_text, flat
    assert "Did you run these knowingly" in flat and "keep the file as it is for now: it's the evidence" in flat
    assert "a hint, not proof" in flat and "is a guess" not in flat, flat
    assert res.to_dict()["history"]["commands"][0]["when"] == when, "in the JSON too"

    # Changed since it was hashed: no History section about other content.
    assert triage.history(history, "0" * 64, res.signature) is None

    # Plain history: the edges are a guess, and said to be.
    history.write_text("python check.py\nfor s in 'EVIL' '.SaveToFile('; do echo $s; done\nls\n")
    quiet(s.scan_tree, tree)
    res, _ = quiet(triage.triage, s, str(history))
    assert not res.history["exact"] and res.history["commands"][0]["when"] is None, res.history
    flat = " ".join(quiet(triage.show, res)[1].split())
    assert "is a guess: this history doesn't mark it" in flat and "no time recorded" in flat, flat
    assert "a hint, not proof" not in flat
    s.engine.dispose()
print("triage history test passed ✓")

print("\nAll command history tests passed ✓")

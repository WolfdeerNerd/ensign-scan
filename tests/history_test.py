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
import errno  # noqa: E402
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


# --- read in pieces: the same commands as split(), however the pieces fall ---------------------------
import random  # noqa: E402

words = [b"#1794801758", b"#1794829061", b": 1700000000:3;", b": 1700000001:0;", b"- cmd: ", b"  when: 1700000001",
         b"ls", b"echo a", b"\\", b"\n", b"\n", b"\r", b"\r\n", b" ", b"x" * 7, b"EVIL",
         b"\x0b", b"\x0c", b"\x1c", b"  when: 17000000012", b"#17948017581",
         b": 1700000002:" + b"7" * 300 + b";", b": 1700000003:" + b"7" * 300 + b"x"]   # past a line's first bytes
rng = random.Random(1834)
with tempfile.TemporaryDirectory() as d:
    for _ in range(400):
        data = b"".join(rng.choice(words) for _ in range(rng.randint(0, 40)))
        if rng.random() < 0.2:
            data = b"- cmd: " + data
        path = Path(d, "h")
        path.write_bytes(data)
        whole = shellhist.split(data)
        fd = os.open(path, os.O_RDONLY)
        try:
            offsets = list(range(len(data) + 1))
            pieces = shellhist.commands_at(fd, len(data), offsets, chunk=rng.choice([1, 2, 3, 7, 64]))
        finally:
            os.close(fd)
        assert (pieces.form, pieces.exact) == (whole.form, whole.exact), (data, pieces.form, whole.form)
        for offset in offsets:
            want = shellhist.containing(whole, offset)
            got = pieces.commands.get(offset)
            assert (got and (got.start, got.end, got.when)) == (want and (want.start, want.end, want.when)), \
                (data, offset, got, want)
# A zsh line whose duration runs past the first bytes kept of a line: still read exactly.
long_zsh = b": 1700000000:" + b"7" * 300 + b";echo EVIL\n: 1700000001:" + b"7" * 300 + b";ls\n"
with tempfile.TemporaryDirectory() as d:
    Path(d, "h").write_bytes(long_zsh)
    fd = os.open(Path(d, "h"), os.O_RDONLY)
    try:
        got = shellhist.commands_at(fd, len(long_zsh), [long_zsh.index(b"EVIL")], chunk=7)
    finally:
        os.close(fd)
    [c] = got.commands.values()
    assert got.form == "zsh, extended" and (c.start, c.when) == (0, 1700000000), (got.form, c)
print("read in pieces test passed ✓")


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

    # A history file whose commands can't be read just now: said under History, with the reason,
    # never a triage with no History section as if there were nothing to show.
    from ensign_scan import shellhist as shellhist_mod
    real_commands_at = shellhist_mod.commands_at

    def failing_read(*args, **kwargs):
        raise OSError(errno.EIO, "Input/output error")

    shellhist_mod.commands_at = failing_read
    try:
        res_unread, _ = quiet(triage.triage, s, str(history))
    finally:
        shellhist_mod.commands_at = real_commands_at
    assert res_unread.history is None and getattr(res_unread, "history_unread", None) == \
        "its commands couldn't be read (Input/output error)", \
        f"a history file whose commands couldn't be read was passed over in silence: {getattr(res_unread, 'history_unread', None)!r}"
    flat = " ".join(quiet(triage.show, res_unread)[1].split())
    assert "History: a command history file: its commands couldn't be read (Input/output error)" in flat, flat
    assert res_unread.to_dict()["history_unread"] == res_unread.history_unread, "in the JSON too"
    assert triage.read_history(history, "0" * 64, res.signature) == (None, "it changed since it was hashed")
    print("history that can't be read test passed ✓")

    # Plain history: the edges are a guess, and said to be.
    history.write_text("python check.py\nfor s in 'EVIL' '.SaveToFile('; do echo $s; done\nls\n")
    quiet(s.scan_tree, tree)
    res, _ = quiet(triage.triage, s, str(history))
    assert not res.history["exact"] and res.history["commands"][0]["when"] is None, res.history
    flat = " ".join(quiet(triage.show, res)[1].split())
    assert "is a guess: this history doesn't mark it" in flat and "no time recorded" in flat, flat
    assert "a hint, not proof" not in flat

    # --- read in pieces: a "history" of any size never sits in memory whole ------------------------
    # A file is taken as a history by its name alone, so it can be any size. The commands the
    # signature matched in are found by reading the file in pieces; memory doesn't grow with it.
    import hashlib
    import shlex
    import tracemalloc
    from ensign_scan.sigmatch import Match, Part, Signature

    def signature_at(*offsets):
        part = Part(None, "bytes", "", raw={"pattern": b"EVIL".hex()},
                    matches=[Match(o, 4) for o in offsets], total=len(offsets))
        return Signature("Test.Evil", True, parts=[part])

    big = tree / ".zsh_history"
    with open(big, "wb") as fh:
        line = b": 1700000000:0;" + b"echo filler " * 8 + b"\n"
        fh.write(line * (64 * 2**20 // len(line)))
        at = fh.tell() + len(b": 1700000001:0;echo ")
        fh.write(b": 1700000001:0;echo EVIL\n: 1700000002:0;ls\n")
    digest = hashlib.sha256(big.read_bytes()).hexdigest()
    tracemalloc.start()
    h = triage.history(big, digest, signature_at(at))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 8 * 2**20, f"a {big.stat().st_size >> 20} MiB history took {peak >> 20} MiB to read"
    [command] = h["commands"]
    assert command["command"] == "echo EV·IL" and command["when"] is not None, command
    assert h["form"] == "zsh, extended" and h["exact"], h
    big.unlink()

    # A command too long to show is pointed to, not printed: its span, and a way to read it safely.
    long_cmd = b"echo " + b"x" * (80 * 1024) + b" EVIL"
    history.write_bytes(b"#1794801758\nls\n#1794829061\n" + long_cmd + b"\n#1794839047\npwd\n")
    start = history.read_bytes().index(b"#1794829061")
    data = history.read_bytes()
    h = triage.history(history, hashlib.sha256(data).hexdigest(), signature_at(data.index(b"EVIL")))
    [command] = h["commands"]
    assert command["command"] is None and command["too_long"], command
    assert command["offset"] == start and command["length"] == len(b"#1794829061\n" + long_cmd + b"\n"), command
    res = triage.Result(str(history), len(data), hashlib.sha256(data).hexdigest(), False, "infected", None,
                        triage.Coverage(triage.SCANNED, ""), None, triage.Recheck(False))
    res.history = h
    flat = " ".join(quiet(triage.show, res)[1].split())
    assert "too long to show here" in flat, flat
    assert (f"tail -c +{start + 1} {shlex.quote(str(history))} | head -c {command['length']} | cat -v | less"
            in flat), flat
    s.engine.dispose()
print("triage history test passed ✓")

print("\nAll command history tests passed ✓")

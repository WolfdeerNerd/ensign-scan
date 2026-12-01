"""The quick check for personal information inside a file.

Checked here:

  * your username, real name, hostname and home folder's path are found,
    as plain text and as UTF-16, and only as whole words;
  * email addresses (counted, masked) and common credential formats;
  * a match across a chunk boundary is found once, not twice or never;
  * a limited read says so;
  * nothing found is printed as it is: never the username itself;
  * the lists' warning: given when something is found, skipped for files
    over the limit or that can't be read;
  * common words (root, user, steam...) never count as you.

    python3 tests/personal_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import personal  # noqa: E402

YOU = {
    "username": ("your username", b"example"),
    "real-name": ("your real name", b"Example Person"),
    "hostname": ("your hostname", b"examplehost"),
    "home-path": ("your home folder's path", b"/home/example"),
}
real_you = personal._you
personal._you = lambda: YOU


def wide(text: bytes) -> bytes:
    return text.decode().encode("utf-16-le")


def kinds(result) -> dict[str, int]:
    return {f.kind: f.count for f in result.found}


with tempfile.TemporaryDirectory() as d:
    f = Path(d, "sample.bin")

    # --- you, as text and as UTF-16, whole words only ---------------------------------------
    f.write_bytes(b"\0user=example;" + wide(b"example") + b" notexamples " + b"example_x "
                  + b"Example Person at examplehost, /home/example/.config")
    found = personal.check(f)
    k = kinds(found)
    assert k["username"] == 3, f"two plain + one UTF-16, not inside other words: {k}"
    assert k["real-name"] == 1 and k["hostname"] == 1 and k["home-path"] == 1, k
    assert found.whole and found.note is None
    summary = found.summary()
    assert "example" not in summary and "examplehost" not in summary, "never the values themselves"
    assert "your username (3 times)" in summary and "your hostname (once)" in summary, summary
    print("you test passed ✓")

    # --- emails and credentials ------------------------------------------------------------------
    f.write_bytes(b"contact: alice@example.org, bob@example.net\n"
                  b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
                  b"AKIAABCDEFGHIJKLMNOP " + b"ghp_" + b"a" * 36 + b" "
                  b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl ")
    found = personal.check(f)
    k = kinds(found)
    for kind in ("private-key", "aws-key", "github-token", "jwt", "email"):
        assert kind in k, (kind, k)
    email = next(x for x in found.found if x.kind == "email")
    assert email.label == "2 email addresses, such as a…@e….org", email
    assert "alice" not in found.summary() and "AKIA" not in found.summary()
    assert found.found[0].kind == "private-key", "credentials first: they matter most"
    f.write_bytes(b"AKIAABCDEFGHIJKLMNOPQ is too long to be a key")
    assert "aws-key" not in kinds(personal.check(f))
    print("emails and credentials test passed ✓")

    # --- chunks: a match on the boundary counts once ------------------------------------------
    real = personal._CHUNK, personal._OVERLAP
    personal._CHUNK, personal._OVERLAP = 64, 32
    try:
        f.write_bytes(b"x" * 60 + b" example " + b"y" * 200 + b" example ")
        assert kinds(personal.check(f))["username"] == 2
        # A limit: only what was read, and said.
        part = personal.check(f, limit=128)
        assert kinds(part)["username"] == 1 and not part.whole and "first" in part.note, part
    finally:
        personal._CHUNK, personal._OVERLAP = real
    print("chunks and limits test passed ✓")

    # --- nothing found -----------------------------------------------------------------------
    f.write_bytes(b"plain game data, nothing about anyone")
    assert personal.check(f).found == []
    print("nothing found test passed ✓")

    # --- the lists' warning ------------------------------------------------------------------
    f.write_bytes(b"save file of example")
    line = personal.list_line(str(f))
    assert line.startswith("Holds personal information: your username (once)") and "example." not in line
    f.write_bytes(b"nothing")
    assert personal.list_line(str(f)) is None
    assert personal.list_line(str(Path(d, "gone.bin"))) is None, "unreadable: skipped, never claimed"
    # The whole file, however large: the username sits past the old 256 MiB limit.
    with open(f, "wb") as fh:
        fh.truncate(300 * 2**20)
        fh.seek(290 * 2**20)
        fh.write(b" example ")
    assert personal.list_line(str(f)) is not None, "a large file is checked to the end"
    print("list warning test passed ✓")

# --- sweep regressions ------------------------------------------------------------------------
personal._you = lambda: YOU
with tempfile.TemporaryDirectory() as d:
    f = Path(d, "sample.bin")
    f.write_bytes(b"a@example.org b@example.org c@example.org")
    email = next(x for x in personal.check(f).found if x.kind == "email")
    assert email.count == 3 and email.label.startswith("3 email addresses"), email
    # UTF-16: a username inside a longer word isn't the username.
    f.write_bytes(wide(b"Xexample") + b" " + wide(b"exampleY"))
    assert "username" not in kinds(personal.check(f)), "inside a word, in UTF-16"
    f.write_bytes(b"\0\0" + wide(b"example") + b"\0\0")
    assert kinds(personal.check(f)).get("username") == 1, "on its own, in UTF-16"
    # A limit under a MiB is said in readable units, not "0 MiB".
    f.write_bytes(b"x" * 5000)
    note = personal.check(f, limit=1000).note
    assert note == "Only the first 1000 B of 4.9 KiB were checked.", note
personal._you = real_you
print("sweep regressions test passed ✓")

# --- who you are: common words never count ---------------------------------------------------
personal._you = real_you
import socket  # noqa: E402

real_host = socket.gethostname
socket.gethostname = lambda: "localhost"
try:
    you = personal._you()
    assert "hostname" not in you, "localhost identifies no one"
    for kind, (_label, text) in you.items():
        assert text.decode(errors="replace").lower() not in personal._COMMON, (kind, text)
finally:
    socket.gethostname = real_host
print("who you are test passed ✓")

# A flagged file swapped for a FIFO (anything running as you can do that, and the
# infected list is printed at the end of a run with sudo too): refused at once, not
# waited on forever (the test's own time limit would end it). An empty file holds nothing.
import os  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    fifo = Path(d, "swapped.exe")
    os.mkfifo(fifo)
    try:
        personal.check(fifo)
        raise AssertionError("a FIFO was read")
    except OSError:
        pass
    assert personal.list_line(str(fifo)) is None, "can't be read: nothing claimed"
    Path(d, "empty").write_bytes(b"")
    assert personal.check(Path(d, "empty")).found == []
print("swapped file test passed ✓")

print("\nAll personal information tests passed ✓")

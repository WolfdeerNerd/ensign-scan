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

import hashlib
import io  # noqa: E402
import os  # noqa: E402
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
    notice = personal.list_warning(str(f))
    assert notice.loud and notice.lines[0] == "Yours: your username (once).", notice
    assert "report malware refuse it" in notice.lines[-1] and not any("example" in x for x in notice.lines)
    # A credential: said first, with what to do about it. Never its value.
    token = "ghp_" + "A1b2C3d4" * 5
    f.write_bytes(f"export GH_TOKEN={token}\nexport GH_TOKEN={token}\n".encode())
    notice = personal.list_warning(str(f))
    assert notice.loud and notice.lines[0].startswith("A GitHub token (2 times): anyone who has this "
                                                      "file can use it. Revoke it"), notice
    assert not any(token in x for x in notice.lines)
    # Email addresses alone: a note, not the red block. In a file that's exactly what
    # Steam or a package shipped (the check read that same content), they're public.
    f.write_bytes(b"by a@mail.org and b@mail.org")
    notice = personal.list_warning(str(f))
    assert not notice.loud and "may not be yours" in notice.lines[0], notice
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    notice = personal.list_warning(str(f), "Steam", digest)
    assert not notice.loud and "exactly what Steam shipped, so they are public" in notice.lines[0], notice
    notice = personal.list_warning(str(f), "Steam", "0" * 64)
    assert "may not be yours" in notice.lines[0], "other content than Steam vouched for: not public"
    # Public content never plays down something of yours, or a credential.
    f.write_bytes(b"by a@mail.org, built by example")
    notice = personal.list_warning(str(f), "Steam", hashlib.sha256(f.read_bytes()).hexdigest())
    assert notice.loud and notice.lines[-2] == "Also: an email address (a…@m….org).", notice
    # In the lists: a red block with a heading of its own, not one more dim line.
    import contextlib  # noqa: E402
    import io  # noqa: E402

    from ensign_scan import reports  # noqa: E402
    f.write_bytes(f"export GH_TOKEN={token}\n".encode())
    with contextlib.redirect_stdout(io.StringIO()) as out:
        reports.personal_block(personal.list_warning(str(f)), 6)
    shown_lines = out.getvalue().splitlines()
    assert shown_lines[0] == "      ┃ PERSONAL INFORMATION IN THIS FILE", shown_lines
    assert all(x.startswith("      ┃ ") for x in shown_lines) and token not in out.getvalue()
    f.write_bytes(b"by a@mail.org")
    with contextlib.redirect_stdout(io.StringIO()) as out:
        reports.personal_block(personal.list_warning(str(f)), 6)
    assert "┃" not in out.getvalue() and "Personal: Has an email address" in out.getvalue(), out.getvalue()
    f.write_bytes(b"nothing")
    assert personal.list_warning(str(f)) is None
    # Unreadable: said, quietly, never left silent (silence reads as "checked, nothing
    # found"), and nothing is claimed about the contents. The reason, never the path.
    notice = personal.list_warning(str(Path(d, "gone.bin")))
    assert notice is not None and not notice.loud, "unreadable: said, not silent"
    assert notice.lines == ["Not checked for personal information: it couldn't be opened "
                            "(No such file or directory)."], notice
    # The whole file, however large: the username sits past the old 256 MiB limit.
    with open(f, "wb") as fh:
        fh.truncate(300 * 2**20)
        fh.seek(290 * 2**20)
        fh.write(b" example ")
    assert personal.list_warning(str(f)) is not None, "a large file is checked to the end"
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
    # A file that comes up shorter than its size: the note gives what was read, not what was
    # asked for ("the first 4.0 KiB of 4.0 KiB" said nothing was missing). In-process, and from
    # the child's answer.
    shrank = personal._check(io.BytesIO(b"x" * 2048), 4096, None)
    assert not shrank.whole and shrank.note == "Only the first 2.0 KiB of 4.0 KiB were checked.", \
        f"the note gave the bytes asked for, not the bytes read: {shrank.note!r}"
    answer = {"whole": False, "program": False, "checked": 2048, "sha256": None, "found": [], "examples": 0}
    shrank = personal._from_child(answer, {}, 4096, None)
    assert shrank.note == "Only the first 2.0 KiB of 4.0 KiB were checked.", shrank.note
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
with tempfile.TemporaryDirectory() as d:
    fifo = Path(d, "swapped.exe")
    os.mkfifo(fifo)
    try:
        personal.check(fifo)
        raise AssertionError("a FIFO was read")
    except OSError:
        pass
    notice = personal.list_warning(str(fifo))
    assert notice.lines == ["Not checked for personal information: it isn't a regular file now."], \
        "can't be read: said, and nothing claimed about its contents"
    Path(d, "empty").write_bytes(b"")
    assert personal.check(Path(d, "empty")).found == []
print("swapped file test passed ✓")

# A token or an email address stored as UTF-16 (KDE's clipboard history is big-endian,
# Windows programs little-endian) is found too, and counted once: UTF-16LE text also
# reads as big-endian one byte on.
token = "ghp_" + "A1b2C3d4" * 5
for encoding in ("utf-16-le", "utf-16-be"):
    found = personal.check_bytes(b"xx" + f"copied {token} for me@mail.org".encode(encoding) + b"yy")
    counts = {x.kind: x.count for x in found.found}
    assert counts == {"github-token": 1, "email": 1}, (encoding, counts)
    assert found.keep_private(), encoding
# Who you are, in big-endian UTF-16 too, as a whole word only, counted once.
personal._you = lambda: YOU
for encoding in ("utf-16-le", "utf-16-be"):
    assert {x.kind: x.count for x in personal.check_bytes("Xexample exampleY".encode(encoding)).found} == {}
    assert {x.kind: x.count for x in personal.check_bytes(
        b"zz" + "saved by example.".encode(encoding) + b"yy").found} == {"username": 1}, encoding
    assert {x.kind: x.count for x in personal.check_bytes("saved by example".encode(encoding)).found} \
        == {"username": 1}, ("at the very end", encoding)
personal._you = real_you
print("UTF-16 credentials test passed ✓")

# --- passwords written out ----------------------------------------------------------------------
personal._you = lambda: {}
for text in (b"export DB_PASSWORD=Hunter2!", b'{"password": "s3cr3t-Pw"}', b"password: Tr0ub4dor&3\n",
             b"sshpass -p hunter22 ssh host", b"mysql -u root -pS3cret01 db", b"curl --password Zx9pass01",
             b"git clone https://name:Abc123xyz@example.com/repo"):
    found = personal.check_bytes(text)
    kinds_found = {x.kind for x in found.found}
    assert "password" in kinds_found and found.keep_private(), text
    notice = personal.warning(found)
    assert notice.loud and "Change it wherever it's used" in notice.lines[0], notice
    assert not any(v in " ".join(notice.lines) for v in ("Hunter2", "s3cr3t", "Tr0ub4dor", "hunter22",
                                                         "S3cret01", "Zx9pass01", "Abc123xyz")), notice
# What programs and usage text are full of: not passwords.
for text in (b"password=%s", b"Password: Incorrect\n", b"password=********", b"password=required",
             b"PASSWORD=changeit", b"https://user:password@example.com", b"password=${PW}",
             b"--password <pw>", b"--password=user-password]", b"def login(password=None):",
             b"https://example.com:123,name:bar@example.org"):
    assert "password" not in {x.kind for x in personal.check_bytes(text).found}, text
personal._you = real_you
# A Google API key is often meant to be public (browsers carry their own): said, with
# what to check if it's yours, but on its own it neither turns the warning red nor
# stops a report. With something of yours beside it, the file is still private.
personal._you = lambda: {}
google = b"AIza" + b"B" * 35
found = personal.check_bytes(b"chromium " + google + b" by a@mail.org")
assert not found.keep_private(), "a Google key alone doesn't make a file private"
notice = personal.warning(found)
assert not notice.loud and notice.lines[0].startswith("Has a Google API key (once). Those are often meant "
                                                      "to be public"), notice
assert "Revoke" not in " ".join(notice.lines) and "AIza" not in " ".join(notice.lines), notice
found = personal.check_bytes(google + b" export DB_PASSWORD=Hunter2!")
notice = personal.warning(found)
assert found.keep_private() and notice.loud and notice.lines[1].startswith("Also: a Google API key"), notice
personal._you = real_you
# Named any way round, and masked in a line shown from a file: credentials cut short,
# email addresses masked as the lists mask them, what ends a value kept.
personal._you = lambda: {}
assert "password" in {x.kind for x in personal.check_bytes(b"export Passwd=Hunter2!").found}
line = personal.masked(f"git config user.email me@mail.org; export Passwd=Hunter2!; gh {token}".encode()).decode()
assert line == "git config user.email m…@m….org; export Passwd=…; gh ghp_…", line
personal._you = real_you
print("passwords test passed ✓")

# --- documentation examples: not counted, but said ---------------------------------------------
JWT_SAMPLE = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
              "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
              "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
real_key = "AKIA" + "Q" * 9 + "ZXYWVUT"
r = personal.check_bytes(f"id=AKIAIOSFODNN7EXAMPLE tok={JWT_SAMPLE} id2={real_key} ".encode())
assert kinds(r).get("aws-key") == 1 and "jwt" not in kinds(r) and r.examples == 2, (kinds(r), r.examples)
lines = personal.warning(r).lines
assert any(line.startswith("Not counted: 2 well-known documentation examples") for line in lines), lines
r = personal.check_bytes(b"only AKIAIOSFODNN7EXAMPLE here")
assert not r.found and r.examples == 1 and personal.warning(r) is None, "nothing else: nothing to say"
r = personal.check_bytes(b"also AKIAI44QH8DHBEXAMPLE here")
assert not r.found and r.examples == 1, "AWS's second documented example key"
look_alike = "AKIA" + "Q" * 9 + "EXAMPLE"   # ends like the examples, but isn't one of them
r = personal.check_bytes(f"key {look_alike} ".encode())
assert kinds(r).get("aws-key") == 1 and r.examples == 0, \
    f"only the exact documented keys are set aside, not anything ending in EXAMPLE: {kinds(r)}, {r.examples}"
print("documentation examples test passed ✓")

# --- a large data file: a line saying its credentials may be other people's ---------------------
big = b"text " * (personal.LARGE_DATA // 5) + f" key {real_key}".encode()
r = personal.check_bytes(big)
assert not r.program and r.checked >= personal.LARGE_DATA
lines = personal.warning(r).lines
assert lines[0].startswith("A large data file") and "all are listed below" in lines[0], lines
assert any(line.startswith("An AWS access key") for line in lines), "every finding still listed"
assert not personal.warning(personal.check_bytes(f"key {real_key}".encode())).lines[0].startswith("A large"), \
    "a small file: no such line"
r = personal.check_bytes(b"MZ" + big)
assert r.program and not personal.warning(r).lines[0].startswith("A large"), "a program: no such line"
print("large data file test passed ✓")

print("\nAll personal information tests passed ✓")

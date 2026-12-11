"""Regression tests for bugs found in the Nov 2026 review sweep.
Run: python3 tests/hardening_test.py   (as your normal user)

Each test reproduces the original failure; each fails without its fix.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign: the tests
# live in tests/, so without this "import ensign_scan" would find whatever
# is installed (or nothing) instead of the code next to them.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib
import io
import os
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from sqlalchemy.orm import Session

from ensign_scan.clamd import ClamdClient
from ensign_scan.db import make_engine
from ensign_scan.fsutil import open_for_scan, shown
from ensign_scan.models import FileRecord, utcnow
from ensign_scan.notify import build_message
from ensign_scan.reports import error_summary, list_infected, scan_summary
from ensign_scan.runlock import RunLock

REPO = ROOT
tmp = Path(tempfile.mkdtemp(prefix="ensign_hardening_"))


def quietly(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


# ----------------------------------------------------------------------
# 1. Scoped reports: exact directory, not LIKE wildcards or case-folding
# ----------------------------------------------------------------------
engine = make_engine(f"sqlite:///{tmp / 'scope.db'}")
inside = ["/home/alice/my_docs/a.exe", "/home/alice/my_docs/sub/b.exe"]
outside = ["/home/alice/myXdocs/c.exe", "/home/alice/My_Docs/d.exe", "/home/alice/my_docs2/e.exe",
           "/home/alice/my_docs"]   # a FILE named like the dir is only included when asked for exactly
with Session(engine) as s:
    for p in inside + outside:
        s.add(FileRecord(filepath=p, filename=p.rsplit("/", 1)[1], file_hash="x",
                         scan_status="infected", threat_name="Eicar", last_scanned=utcnow()))
    s.commit()
hits, _ = quietly(list_infected, engine, paths=["/home/alice/my_docs/"])
got = sorted(h["filepath"] for h in hits)
assert got == sorted(inside + ["/home/alice/my_docs"]), got
summary, _ = quietly(scan_summary, engine, paths=["/home/alice/my_docs"])
assert summary["total"] == 3, summary
hits, _ = quietly(list_infected, engine, paths=["/"])
assert len(hits) == len(inside + outside), "'/' covers everything"
print("scope test passed ✓")

# ----------------------------------------------------------------------
# 2. Markup in names: no crash, nothing hidden
# ----------------------------------------------------------------------
assert shown("a[/b]") == "a\\[/b]"
assert shown("x[black on black]") == "x\\[black on black]"
assert shown("two\nlines") == "two\\nlines"
with Session(engine) as s:
    p = "/home/alice/a[/b]/x.txt"
    s.add(FileRecord(filepath=p, filename="x.txt", file_hash="x", scan_status="error",
                     scan_result=f"{p}: odd [/red] ERROR", last_scanned=utcnow()))
    s.commit()
_, out = quietly(error_summary, engine)   # raised rich.errors.MarkupError before
assert "a[/b]" in out, out
print("markup test passed ✓")

# ----------------------------------------------------------------------
# 3. Desktop alert body: names are plain text, one line each
# ----------------------------------------------------------------------
_, body, _ = build_message({"infected": 2}, [{"filepath": "/x/<a href=evil>Clean.exe"},
                                              {"filepath": "/x/b\nInfected: 0"}])
assert "<a" not in body and "&lt;a href=evil&gt;" in body, body
assert body.count("\n") == 1, f"a name must not add lines: {body!r}"
print("notification test passed ✓")

# ----------------------------------------------------------------------
# 4 + 5. The CLI: lock respected by writing flag combos; relative targets
# ----------------------------------------------------------------------
data = tmp / "data"
data.mkdir()
cfg = tmp / "cfg.toml"
cfg.write_text(f'data_dir = "{data}"\nclamd_socket = "{tmp / "none.sock"}"\n')
make_engine(f"sqlite:///{data / 'system.db'}")
with sqlite3.connect(data / "system.db") as c:
    c.execute("INSERT INTO files (filepath, filename, file_hash, scan_status) "
              "VALUES ('/gone/file', 'file', 'x', 'error')")


def cli(*argv, cwd=REPO):
    return subprocess.run([sys.executable, str(REPO / "main.py"), "--config", str(cfg), *argv],
                          capture_output=True, text=True, cwd=cwd)


lock = RunLock(data / "ensign.lock")
lock.acquire()  # a scan is running
out = cli("--suggest-fixes", "--purge-missing")
lock.release()
# This test holds the lock itself, so the run also says the holder doesn't look like Ensign.
assert out.returncode == 75 and "run lock is held" in out.stdout, out.stdout[-300:]
with sqlite3.connect(data / "system.db") as c:
    assert c.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 1, "nothing purged under the lock"

home = tmp / "home"
(home / "Downloads").mkdir(parents=True)
(home / "Downloads" / "a.txt").write_text("hi")
cli("--no-scan", "--skip-rescans", "Downloads", cwd=home)
with sqlite3.connect(data / "system.db") as c:
    stored = [r[0] for r in c.execute("SELECT filepath FROM files WHERE filename = 'a.txt'")]
assert stored == [str(home / "Downloads" / "a.txt")], stored
print("cli test passed ✓")

# ----------------------------------------------------------------------
# 6. A backslash in a file name must not break the clamd reply handling
# ----------------------------------------------------------------------


class FildesFake(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        buf = b""
        while (b := sock.recv(1)) not in (b"", b"\0", b"\n"):
            buf += b
        _, fds, _, _ = socket.recv_fds(sock, 1, 1)
        os.close(fds[0])
        sock.sendall(b"fd[7]: OK\0")


sock_path = str(tmp / "fake.sock")
server = socketserver.ThreadingUnixStreamServer(sock_path, FildesFake)
threading.Thread(target=server.serve_forever, daemon=True).start()
weird = tmp / "report\\1final \\g<0>.txt"
weird.write_text("data")
fd, _ = open_for_scan(weird)
try:
    outcome = ClamdClient(sock_path).scan_fd(fd, label=str(weird))  # raised re.error before
finally:
    os.close(fd)
assert outcome.raw == f"{weird}: OK", outcome.raw
server.shutdown()
print("backslash name test passed ✓")

# ----------------------------------------------------------------------
# 7. Credential paths match whole components, never fragments
#    (a HIGH match means the file is never scanned)
# ----------------------------------------------------------------------
from ensign_scan.secrets import Confidence, classify  # noqa: E402

not_secrets = [
    "/h/notes/.bitcoin-notes/todo.md",
    "/h/Downloads/.dogecoin-memes/meme.png",
    "/h/mnt/.sshfs-cache/proj/config",
    "/h/old/.kube-backup/config",
    "/h/.config/gcloud-sdk-docs/readme.txt",
    "/h/app/.gnupg-tools/private-keys-v1.d-notes.txt",
    "/h/eth/keystore-backup/UTC--notes.txt",
]
for path in not_secrets:
    assert classify(path) != Confidence.HIGH, f"fragment match would hide {path}"
still_secrets = [
    "/h/.bitcoin/wallet.dat", "/h/.ssh/config", "/h/.kube/config",
    "/h/.gnupg/private-keys-v1.d/A.key", "/h/.config/gcloud/credentials.db",
    "/h/.ethereum/keystore/UTC--2020-01-01T00-00-00.0Z--abc",
    "/h/.kde/share/apps/kwallet/x", "/h/.local/share/kwalletd/kdewallet.kwl",
]
for path in still_secrets:
    assert classify(path) == Confidence.HIGH, f"real credential path missed: {path}"
print("whole-component secrets test passed ✓")


# --- is_dir_or_raise: "not there" is False, "can't look" raises ---------------
# Path.is_dir() returns False for both from Python 3.14, so a folder that
# can't be entered read as no folder at all.
from ensign_scan.fsutil import is_dir_or_raise  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    locked = Path(d, "locked")
    (locked / "inner").mkdir(parents=True)
    Path(d, "file").write_text("x")
    assert is_dir_or_raise(locked / "inner") is True
    assert is_dir_or_raise(Path(d, "missing")) is False
    assert is_dir_or_raise(Path(d, "file")) is False
    assert is_dir_or_raise(Path(d, "file", "below")) is False, "a path through a file isn't an error"
    locked.chmod(0)
    try:
        try:
            is_dir_or_raise(locked / "inner")
            raise AssertionError("a folder that can't be entered read as no folder")
        except PermissionError:
            pass
    finally:
        locked.chmod(0o700)
print("is_dir_or_raise test passed ✓")


print("\nAll hardening tests passed ✓")

"""report triage (ensign_scan/triagereport.py): a report made to be shared.

  * nothing that identifies you gets in: no file name, folder or path, no
    username, real name, hostname or home path, none of the file's bytes,
    no personal information found in it (only counted), no Steam game name,
    no command from a command history;
  * what it's for does get in: the kind of file and place, size, SHA-256,
    the signature, where it matched (offsets), coverage, origin, the
    assessment;
  * the safety net: what slips in anyway (an error message with a path, a
    credential) is replaced or masked, and if something identifying is
    still found, nothing is written;
  * Markdown and JSON come from the same data; both are readable only by
    you, in a folder only you can open, named from the hash.

All the names below are made up.

    python3 tests/triagereport_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import errno  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import personal, steam, triage, triagereport  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
from ensign_scan.clamd import ScanOutcome, ScanStatus  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from the scanner's fake clamd

USER, REAL, HOST = "exampleuser", "Example Person", "examplehost"


class FakeClamd:
    """Flags content with "EVIL" in it as Test.Evil (the same as triage_test's)."""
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
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args, **kwargs)


with tempfile.TemporaryDirectory() as d:
    home = Path(d, "home", USER)
    downloads = home / "Downloads"
    downloads.mkdir(parents=True)
    flagged = downloads / f"{USER}-tax-return.dll"
    flagged.write_bytes(b"MZ settings of " + USER.encode() + b" and EVIL bytes, private-note")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    max_workers=2)
    s = Scanner(config, clamd=FakeClamd())
    quiet(s.scan_tree, downloads)
    dbdir = Path(d, "clamav")
    dbdir.mkdir()
    (dbdir / "local.ndb").write_text("Test.Evil:0:*:4556494c\n")   # "EVIL"
    s._rules_db_dir = lambda: dbdir

    real_you, real_home = personal._you, triagereport.HOME
    personal._you = lambda: {"username": ("your username", USER.encode()),
                             "real-name": ("your real name", REAL.encode()),
                             "hostname": ("your hostname", HOST.encode()),
                             "home-path": ("your home folder's path", os.fsencode(home))}
    triagereport.HOME = home
    try:
        res = quiet(triage.triage, s, str(flagged))
        assert res.detection.signature == "Test.Evil" and res.signature.parts[0].matches, res
        assert [f.kind for f in res.personal.found] == ["username"], res.personal
        # What a real run could add: a Steam game, a command history, an error with a path.
        res.origin.append(triage.Origin("steam", steam.MATCH, "Secret Example Game",
                                        "installed by Steam for Secret Example Game, exactly"))
        res.history = {"form": "plain", "exact": True,
                       "commands": [{"offset": 3, "when": None, "command": "ssh exampleuser@x"}]}
        res.recheck.how = f"couldn't open {flagged}: on {HOST}, for {REAL}"

        md_path, js_path = triagereport.save(res, config.data_dir, "test")
        md, js = md_path.read_text(), js_path.read_text()
        both = md + js

        # --- nothing that identifies you --------------------------------------------------------
        for leak in (USER, REAL, HOST, str(home), "tax-return", "Secret Example Game",
                     "settings of", "private-note", "ssh "):
            assert leak.lower() not in both.lower(), f"{leak!r} got into the report"
        assert flagged.name not in both and str(downloads) not in both
        assert "<the file>" in both, "an error quoting the path keeps its sense, not the path"
        print("nothing identifying test passed ✓")

        # --- what it's for ----------------------------------------------------------------------
        data = json.loads(js)
        assert data["schema"] == triagereport.SCHEMA
        assert data["file"]["where"] == "your Downloads folder", data["file"]
        assert data["file"]["kind"] == "a program" and data["file"]["extension"] == "dll"
        assert data["file"]["sha256"] == hashlib.sha256(flagged.read_bytes()).hexdigest()
        offset = flagged.read_bytes().index(b"EVIL")
        assert data["signature"]["parts"][0]["matches"] == [{"offset": offset, "length": 4}], data["signature"]
        assert "preview" not in js, "a match's preview is the file's own bytes"
        assert data["personal_information"]["found"] == [
            {"kind": "username", "label": "your username", "count": 1}], data["personal_information"]
        assert data["command_history"] == {"commands_matched": 1}
        assert data["origin"][0]["summary"].startswith("installed by Steam, exactly")
        assert data["detection"]["signature"] == "Test.Evil" and data["assessment"]["reasons"]
        for words in ("# Ensign triage report", "Before you share this", "your Downloads folder",
                      "Test.Evil", f"byte {offset:,} (4 bytes)", "your username: 1",
                      "Ensign never sends anything", "report fp PATH"):
            assert words in md, (words, md)
        print("what it holds test passed ✓")

        # --- private: only you can read it; named from the hash, never the file ----------------
        folder = Path(config.data_dir) / triagereport.FOLDER
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        for p in (md_path, js_path):
            assert stat.S_IMODE(p.stat().st_mode) == 0o600, oct(p.stat().st_mode)
            assert p.name.startswith(data["file"]["sha256"][:16]), p.name
        print("private files test passed ✓")

        # --- the file opens but its first bytes can't be read: the kind is unknown, said ---------
        # Answered like a file that can't be opened, not by refusing the whole report as if it
        # couldn't be saved.
        real_pread = os.pread

        def failing_pread(fd, n, offset):
            raise OSError(errno.EIO, "Input/output error")

        os.pread = failing_pread
        try:
            built = triagereport.build(res, "test")
        except OSError as exc:
            raise AssertionError(f"a read error in the file's kind ended the report: {exc}") from None
        finally:
            os.pread = real_pread
        assert built["file"]["kind"] == "unknown (it couldn't be read just now)", built["file"]
        print("unreadable kind test passed ✓")

        # --- the safety net ---------------------------------------------------------------------
        # Replaced wherever it slipped in, in any case, even beside a dot or a dash.
        out = triagereport.scrub(f"at {home}/x, {USER.upper()}.conf, -{HOST}-, {REAL.lower()}")
        for leak in (USER, HOST, REAL, str(home)):
            assert leak.lower() not in out.lower(), (leak, out)
        # A credential is masked.
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        assert token not in triagereport.scrub(f"token {token} here")
        # Something identifying left after cleaning: nothing is written.
        real_check = personal.check_text_here
        personal.check_text_here = lambda data: personal.Result(
            checked=len(data), whole=True, found=[personal.Found("username", "your username", 1, 0)])
        try:
            before = sorted(folder.iterdir())
            try:
                triagereport.save(res, config.data_dir, "test")
                raise AssertionError("written despite the safety net")
            except triagereport.Unsafe:
                pass
            assert sorted(folder.iterdir()) == before, "a refused report left a file behind"
        finally:
            personal.check_text_here = real_check
        print("safety net test passed ✓")
    finally:
        personal._you, triagereport.HOME = real_you, real_home

# --- where: the kind of place, never its name --------------------------------------------------
H = Path("/home/alice")
triagereport.HOME = H
try:
    for path, expected in [
        (H / "Downloads/a.exe", "your Downloads folder"),
        (H / "a.exe", "your home folder"),
        (H / "Projects/private-name/a.exe", "a folder in your home"),
        (H / ".config/app/a.so", "a hidden folder in your home (settings or app data)"),
        (H / ".cache/x/a", "a cache folder in your home"),
        (H / ".local/share/Steam/steamapps/common/Game/a.dll", "a Steam library"),
        (Path("/home/bob/a.exe"), "another user's home folder"),
        (Path("/usr/lib/libx.so"), "under /usr"),
        (Path("/data/stuff/a.bin"), "elsewhere on the system"),
    ]:
        assert triagereport.where(path) == expected, (path, triagereport.where(path))
    assert triagereport._extension(Path("a.DLL")) == "dll"
    assert triagereport._extension(Path("a.verylongname")) is None, "not a plain extension"
    assert triagereport._extension(Path("a")) is None
finally:
    triagereport.HOME = real_home
print("where test passed ✓")

print("\nAll triage report tests passed ✓")

"""A path Ensign can't reach is not a path that's gone.
Run: python3 tests/unreachable_paths_test.py   (as your normal user)

os.path.lexists() is False for a missing file and also for one in a
folder that can't be entered (chmod 000, another user's folder). Only a
missing file is gone. A file that can't be reached keeps its record, keeps
counting toward the exit code, and keeps counting in the Steam watch, and
the reports never call it "no longer on disk".
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import struct  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

import fakescan  # noqa: E402
from ensign_scan import cli, filekind, fsutil, reports, steamwatch  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

fakescan.route()


@contextlib.contextmanager
def locked(folder: Path):
    """The folder can't be entered while inside the block."""
    folder.chmod(0)
    try:
        yield
    finally:
        folder.chmod(0o755)


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


work = Path(tempfile.mkdtemp())
box = work / "box"
box.mkdir()
inside = box / "payload.exe"
inside.write_bytes(b"x")

# --- 1. The helper: only a missing path is gone --------------------------------
is_gone = getattr(fsutil, "is_gone", None)
assert is_gone is not None, "there's no check that tells a missing path from one that can't be reached"
assert is_gone(str(work / "nothing-here")) and is_gone(str(inside / "under-a-file"))
assert not is_gone(str(inside))
with locked(box):
    assert not os.path.lexists(inside), "the test setup should hide the file from lexists()"
    assert not is_gone(str(inside)), "a file in a folder that can't be entered was called gone"


# --- 2. purge-missing keeps the record of a file it can't reach, and says so ---
class FlagEverything:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 2

    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.INFECTED, f"{label}: Win.Test.EICAR_HDB-1 FOUND",
                           threat_name="Win.Test.EICAR_HDB-1")


data = work / "data"
data.mkdir()
cfg = work / "config.toml"
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{box}"]\n')
config = Config.load(cfg)
open_dir = work / "open"
open_dir.mkdir()
gone_file = open_dir / "deleted.exe"
gone_file.write_bytes(b"y")
s = Scanner(config, clamd=FlagEverything())
quiet(s.scan_tree, box)
quiet(s.scan_tree, open_dir)
gone_file.unlink()
with locked(box):
    _, out = quiet(Scanner(config, clamd=FlagEverything()).purge_missing)
with Session(s.engine) as session:
    kept = {p for (p,) in session.query(FileRecord.filepath)}
assert str(inside) in kept, f"purge-missing deleted the record of an infected file it couldn't reach: {out}"
assert str(gone_file) not in kept, "a file that's really gone keeps its record"
assert "can't be reached" in out and "Permission denied" in out, out

# --- 3. The scan's exit code still counts an infected file it can't reach -------
present = getattr(cli, "_infected_present", None)
assert present is not None, "the exit code's check of infected files isn't testable"
with locked(box):
    assert present([{"filepath": str(inside)}]), "an infected file in a folder that can't be entered " \
                                                 "stopped counting toward the exit code"
assert not present([{"filepath": str(gone_file)}]), "a deleted infected file still counts"


# --- 4. The Steam watch doesn't drop a Workshop file it can't reach -------------
def _varint(n: int) -> bytes:
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _field(number: int, value) -> bytes:
    if isinstance(value, int):
        return _varint(number << 3) + _varint(value)
    return _varint(number << 3 | 2) + _varint(len(value)) + value


def manifest(depot: int, files: dict[str, bytes]) -> bytes:
    payload = b""
    for rel, content in files.items():
        name = rel.replace("/", "\\")
        payload += _field(1, _field(1, name.encode()) + _field(3, 0)
                          + _field(4, hashlib.sha1(name.lower().encode()).digest())
                          + _field(5, hashlib.sha1(content).digest()))
    meta = _field(1, depot) + _field(4, 0)
    raw = (struct.pack("<II", 0x71F617D0, len(payload)) + payload + struct.pack("<II", 0x1F4812BE, len(meta))
           + meta + struct.pack("<I", 0x32C415AB))
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("z", raw)
    return zipped.getvalue()


home = work / "home"
apps = home / ".local/share/Steam/steamapps"
(home / ".local/share/Steam/depotcache").mkdir(parents=True)
apps.mkdir(parents=True)
(apps / "appmanifest_10.acf").write_text(
    '"AppState"\n{\n "appid" "10"\n "name" "Example Game"\n "installdir" "game10"\n'
    ' "InstalledDepots"\n {\n  "11"\n  {\n   "manifest" "111"\n  }\n }\n}\n')
(home / ".local/share/Steam/depotcache/11_111.manifest").write_bytes(
    manifest(11, {"Game.exe": b"v1", **{f"d/{i}.pak": bytes([i]) for i in range(12)}}))
item = apps / "workshop" / "content" / "10" / "2000"
(item / "bin").mkdir(parents=True)
(item / "scene.json").write_bytes(b"{}")
(item / "bin" / "helper.exe").write_bytes(b"MZ program")
engine = make_engine(f"sqlite:///{work}/steam.db")
with Session(engine) as session:
    for path in (item / "scene.json", item / "bin" / "helper.exe"):
        raw = path.read_bytes()
        session.add(FileRecord(filepath=str(path), filename=path.name, file_hash=hashlib.sha256(raw).hexdigest(),
                               file_kind=filekind.kind(raw[:4])))
    session.commit()
with locked(item / "bin"):
    quiet(steamwatch.watch, engine, home)
found = [f.key for f in steamwatch.open_findings(engine)]
assert any(k.startswith("workshop-10-2000") for k in found), \
    f"a program in a Workshop folder that can't be entered was dropped from the check: {found}"
engine.dispose()

# --- 5. Reports never call a file they can't reach "no longer on disk" ----------
with locked(box):
    _, out = quiet(reports._print_hotspots, "TEST", [], {str(box): [str(inside)]}, 5)
assert "no longer on disk" not in out, out

print("All unreachable path tests passed ✓")

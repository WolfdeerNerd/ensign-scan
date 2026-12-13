"""Steam watch findings in the status history.
Run: python3 tests/status_history_steam_test.py   (as your normal user)

The first time the Steam watch lists a finding (a Workshop item carrying
code, an update worth a look, a renamed game), it writes a `steam` line:
the finding's ID and what was found. The listed row goes when the game is
uninstalled or the Workshop item changes; the line stays. Each ID gets
one line, however often it's listed. Acknowledging writes nothing (in
protected mode root writes acknowledgments, and never to your database).
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import filekind, history, steamwatch  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import FileRecord, History, SteamPending  # noqa: E402

STEAM = getattr(history, "STEAM", None)
if STEAM is None:
    raise AssertionError("there's no steam event: a Steam finding leaves nothing once its row is deleted")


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


def acf(appid: str, name: str, depots: dict[str, str]) -> str:
    installed = "".join(f'  "{d}"\n  {{\n   "manifest" "{m}"\n  }}\n' for d, m in depots.items())
    return (f'"AppState"\n{{\n "appid" "{appid}"\n "name" "{name}"\n "installdir" "game10"\n'
            f' "InstalledDepots"\n {{\n{installed} }}\n}}\n')


def scanned(engine, folder: Path) -> None:
    """Record every file under folder the way a scan does (hash and kind)."""
    with Session(engine) as session:
        have = {p: r for p, r in ((r.filepath, r) for r in session.query(FileRecord))}
        for dirpath, _dirs, names in os.walk(folder):
            for n in names:
                path = Path(dirpath, n)
                data = path.read_bytes()
                row = have.get(str(path)) or FileRecord(filepath=str(path), filename=n)
                row.file_hash, row.file_kind = hashlib.sha256(data).hexdigest(), filekind.kind(data[:4])
                session.add(row)
        session.commit()


def steam_rows(engine) -> list[History]:
    with Session(engine) as session:
        rows = session.query(History).filter(History.event == STEAM).order_by(History.id).all()
        session.expunge_all()
        return rows


def ids(rows) -> list[str]:
    return [(r.detail or "").split("\n", 1)[0].removeprefix("ID: ") for r in rows]


base = {"Game.exe": b"v1", **{f"data/{i}.pak": bytes([i]) for i in range(12)}}

with tempfile.TemporaryDirectory() as d:
    home = Path(d, "home")
    steam_root = home / ".local/share/Steam"
    apps, cache = steam_root / "steamapps", steam_root / "depotcache"
    apps.mkdir(parents=True)
    cache.mkdir()
    library = str(steam_root.resolve())

    def install(name="Example Game", manifest_id="111", files=None):
        (apps / "appmanifest_10.acf").write_text(acf("10", name, {"11": manifest_id}))
        (cache / f"11_{manifest_id}.manifest").write_bytes(manifest(11, files or base))

    workshop = apps / "workshop" / "content" / "10"
    (workshop / "2000").mkdir(parents=True)
    (workshop / "2000" / "wallpaper.exe").write_bytes(b"MZ program")
    (workshop / "2001").mkdir()
    (workshop / "2001" / "scene.json").write_bytes(b"{}")

    engine = make_engine(f"sqlite:///{d}/ensign.db")
    install()
    scanned(engine, workshop)

    # --- 1. A Workshop finding gets one line, with its ID and what it found ------
    steamwatch.watch(engine, home)
    listed = [f.key for f in steamwatch.open_findings(engine)]
    assert len(listed) == 1, listed
    rows = steam_rows(engine)
    assert ids(rows) == listed, f"steam lines: {ids(rows)}, listed: {listed}"
    assert rows[0].path == library, rows[0].path
    assert "Workshop item carries code" in rows[0].detail and "wallpaper.exe" in rows[0].detail, rows[0].detail
    assert "Example Game (app 10)" in rows[0].detail, rows[0].detail
    assert rows[0].status_before is None and rows[0].status_after is None and not rows[0].signature

    # --- 2. Listed again: still one line ----------------------------------------
    steamwatch.watch(engine, home)
    steamwatch.watch(engine, home)
    assert len(steam_rows(engine)) == 1, ids(steam_rows(engine))

    # --- 3. An update worth a look, and a rename: a line each --------------------
    install(manifest_id="222", files={**base, "run.bat": b"x"})
    steamwatch.watch(engine, home)
    install(name="Example Game Renamed", manifest_id="222", files={**base, "run.bat": b"x"})
    steamwatch.watch(engine, home)
    got = ids(steam_rows(engine))
    assert "update-10-11-222" in got and any(k.startswith("rename-10-") for k in got), got
    update = next(r for r in steam_rows(engine) if ids([r]) == ["update-10-11-222"])
    assert "Update worth a look" in update.detail and "run.bat" in update.detail, update.detail

    # --- 4. Acknowledging writes nothing, and the lines stay ---------------------
    before = len(steam_rows(engine))
    steamwatch.acknowledge(engine, [f.key for f in steamwatch.open_findings(engine)])
    steamwatch.watch(engine, home)
    assert steamwatch.open_findings(engine) == [] and len(steam_rows(engine)) == before

    # --- 5. Uninstalled: the listed rows go, the lines stay; back: no new line ---
    saved = Path(d, "saved")
    shutil.copytree(apps, saved)
    (apps / "appmanifest_10.acf").unlink()
    shutil.rmtree(apps / "workshop")
    steamwatch.watch(engine, home)
    with Session(engine) as session:
        assert session.query(SteamPending).count() == 0
    assert len(steam_rows(engine)) == before, "uninstalling a game removed its history"
    shutil.rmtree(apps)
    shutil.copytree(saved, apps)
    scanned(engine, workshop)
    steamwatch.watch(engine, home)
    with Session(engine) as session:
        assert session.query(SteamPending).count() > 0, "the reinstalled game's findings are listed again"
    assert len(steam_rows(engine)) == before, f"one line per ID: {ids(steam_rows(engine))}"

    # --- 6. A changed Workshop item is a new ID: a new line ----------------------
    (workshop / "2000" / "second.exe").write_bytes(b"MZ another")
    scanned(engine, workshop)
    steamwatch.watch(engine, home)
    assert len(steam_rows(engine)) == before + 1, ids(steam_rows(engine))

    # --- 7. A hostile game name never reaches the screen raw ----------------------
    # (Steam's reader already writes it out escaped; the line must stay that way.)
    install(name="Evil\x1b[2J‮Game", manifest_id="333", files={**base, "run.bat": b"x", "x.dll": b"y"})
    steamwatch.watch(engine, home)
    row = next(r for r in steam_rows(engine) if ids([r]) == ["update-10-11-333"])
    assert "Evil" in row.detail and "Game (app 10)" in row.detail, repr(row.detail)
    line = history._line(row)
    assert "\x1b" not in line and "‮" not in line, repr(line)
    assert "\\n" not in line, f"a line break in the detail was shown as \\n: {line!r}"

    # --- 8. A steam line makes nothing "ever flagged" ----------------------------
    with Session(engine) as session:
        assert not history.ever_flagged(session, library)

    # --- 9. Saved with the listed row, or not at all -----------------------------
    install(manifest_id="444", files={**base, "run.bat": b"x", "y.ps1": b"z"})
    real_add = history._add

    def broken(*args, **kwargs):
        raise RuntimeError("the history can't be written")

    history._add = broken
    try:
        steamwatch.watch(engine, home)
        raise AssertionError("the watch went on when its history line couldn't be written")
    except RuntimeError:
        pass
    finally:
        history._add = real_add
    with Session(engine) as session:
        assert session.query(SteamPending).filter(SteamPending.key == "update-10-11-444").count() == 0, \
            "the finding was saved without its history line"
    steamwatch.watch(engine, home)
    assert "update-10-11-444" in ids(steam_rows(engine)), "the next run doesn't write it"

    # --- 10. history --event steam is accepted -----------------------------------
    assert STEAM in history.EVENTS, history.EVENTS
    engine.dispose()

print("All Steam history tests passed ✓")

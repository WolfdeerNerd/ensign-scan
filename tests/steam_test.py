"""Steam's record as a second opinion on flagged game files (0.12.1).

Checked here:

  * manifests are read as Steam writes them (zipped sections of protobuf),
    plain or with encrypted names, and anything malformed is refused
    without a crash;
  * a flagged file in a game folder that Steam's record has with these
    exact bytes says where it came from -- never "likely false positive",
    since games have shipped malware in their Steam builds -- and becomes a
    warning when ClamAV names a known malware family; the file stays flagged;
  * Workshop content gets a caveat, and a Proton prefix gets nothing;
  * a listed file with other bytes gets a neutral note; an unlisted file,
    a file outside a game folder, or a game Steam has no record of gets
    nothing;
  * the answer is about the flagged content only: a file changed since it
    was flagged gets no answer, and an answer for older content isn't shown;
  * only a library Steam lists for the file's owner counts: a folder that
    just has a "steamapps" in it (an unpacked download, or one nested in a
    game's folder) can't vouch for what's in it;
  * a record swapped and its modification time set back still counts as
    changed, a FIFO in a record's place doesn't hang the run, and a zip
    Python can't open (an unknown compression method) is refused.

Runs anywhere: the Steam library is built here, and clamd is a stand-in.

    python3 tests/steam_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import base64  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import struct  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import allowlist, evidence, findings, pkgdb, reports, steam  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import Evidence, FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402


# --- writing manifests the way Steam does ------------------------------------------------------
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd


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


def manifest(depot: int, files: dict[str, bytes], encrypted: bool = False, folders=()) -> bytes:
    payload = b""
    for rel, content in files.items():
        name = rel.replace("/", "\\")
        shown_name = base64.b64encode(os.urandom(24)) if encrypted else name.encode()
        payload += _field(1, _field(1, shown_name) + _field(2, len(content)) + _field(3, 0)
                          + _field(4, hashlib.sha1(name.lower().encode()).digest())
                          + _field(5, hashlib.sha1(content).digest()))
    for rel in folders:   # a folder entry: flags say Directory, and it has no content hash to match
        name = rel.replace("/", "\\")
        payload += _field(1, _field(1, name.encode()) + _field(3, 64)
                          + _field(4, hashlib.sha1(name.lower().encode()).digest())
                          + _field(5, b"\0" * 20))
    meta = _field(1, depot) + _field(2, 222) + _field(4, int(encrypted))
    raw = (struct.pack("<II", 0x71F617D0, len(payload)) + payload + struct.pack("<II", 0x1F4812BE, len(meta))
           + meta + struct.pack("<II", 0x1B81B817, 0) + struct.pack("<I", 0x32C415AB))
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("z", raw)
    return zipped.getvalue()


def acf(appid: str, name: str, folder: str, depots: dict[str, str]) -> str:
    installed = "".join(f'  "{d}"\n  {{\n   "manifest" "{m}"\n   "size" "1"\n  }}\n' for d, m in depots.items())
    return (f'"AppState"\n{{\n "appid" "{appid}"\n "name" "{name}"\n "installdir" "{folder}"\n'
            f' "InstalledDepots"\n {{\n{installed} }}\n}}\n')


# --- the format, on its own --------------------------------------------------------------------
files = {"bin/Game.dll": b"game EVIL code", "data/Level.pak": b"level data"}
parsed = steam.parse_manifest(manifest(11, files, folders=["bin"]))
assert parsed[steam.name_hash(("bin", "Game.dll"))] == {hashlib.sha1(b"game EVIL code").digest()}
assert steam.name_hash(("BIN", "game.DLL")) == steam.name_hash(("bin", "Game.dll")), "Steam lowercases names"
assert steam.name_hash(("bin",)) not in parsed, "folders aren't files"
assert steam.parse_manifest(manifest(11, files, encrypted=True)) == {
    k: v for k, v in parsed.items()}, "encrypted names match through the name's hash"
for broken in (b"", b"PK\x03\x04 not really a zip", struct.pack("<II", 0x71F617D0, 99) + b"short",
               struct.pack("<II", 0x12345678, 0), struct.pack("<II", 0x71F617D0, 2) + b"\x0a\xff",
               struct.pack("<II", 0x71F617D0, 11) + b"\x0a\x09\x08" + b"\xff" * 8):
    try:
        steam.parse_manifest(broken)
        assert broken == b"", f"accepted a broken manifest: {broken!r}"
    except ValueError:
        pass
vdf = steam.parse_vdf('"A" { "B" "1" "C" { "D" "x\\\\y" } } "Stray" }}')
assert vdf == {"a": {"b": "1", "c": {"d": "x\\y"}}}, vdf

# A string that never closes, full of escaped quotes: each \" was a new place to start a string,
# each read to the end and given up, so the time grew with the square of the size (a 4 MiB .acf,
# the most read, took over a day). Now it's read once. Run in a child so a regression can't hang.
import subprocess  # noqa: E402
hostile = "import sys; sys.path.insert(0, sys.argv[1]); from ensign_scan import steam; " \
          "steam.parse_vdf('\"' + '\\\\\"' * 2**19)"
try:
    subprocess.run([_sys_path.executable, "-I", "-c", hostile, str(ROOT)], check=True, timeout=20)
except subprocess.TimeoutExpired:
    raise AssertionError("1 MiB of escaped quotes in an unclosed string took over 20 s: "
                         "the VDF tokenizer retries from every quote") from None
# An unclosed string ends the text: lenient keeps what came before it, strict calls it cut short.
assert steam.parse_vdf('"A" { "B" "1" } "C" "never closed { \\"D\\" \\"2\\" }') == {"a": {"b": "1"}}
for cut in ('"A" { "B" "1" } "C" "never closed', '"A" { "B" "x\\'):
    try:
        steam.parse_vdf(cut, strict=True)
        raise AssertionError(f"strict accepted an unclosed string: {cut!r}")
    except ValueError:
        pass
# Closed strings read the same as before: the old pattern's tokens, on random well-formed text.
import random  # noqa: E402
import re  # noqa: E402
old = re.compile(r'"((?:[^"\\]|\\.)*)"|([{}])')
rng = random.Random(7)
for _ in range(2000):
    parts = []
    for _ in range(rng.randrange(1, 12)):
        if rng.random() < 0.3:
            parts.append(rng.choice("{}"))
        else:
            parts.append('"' + "".join(rng.choice(['a', ' ', '\\\\', '\\"', '\\n', '{', '}', 'é'])
                                       for _ in range(rng.randrange(0, 6))) + '"')
    text = rng.choice([" ", "\n", "\t"]).join(parts)
    new = steam._TOKEN.findall(text)
    assert all(closed or brace for _q, closed, brace in new), f"a closed string read as unclosed: {text!r}"
    assert [(q, brace) for q, _closed, brace in new] == old.findall(text), text
from ensign_scan.explanations import known_family  # noqa: E402

for name, family in {"Win.Infostealer.Vidar-123-0": "Vidar", "Win.Trojan.LummaStealer-1": "LummaStealer",
                     "Win.Malware.Stealc-10012345-0": "Stealc", "Win.Trojan.DarkKomet-1234-1": "DarkKomet",
                     "PUA.Win.Trojan.Remcos-9-0": "Remcos",
                     # real ClamAV signature names, seen flagging legitimate files; none is a known family
                     "Win.Packed.Mikey-9859688-0": None, "Win.Packer.MalwareCrypter-6620810-1": None,
                     "Win.Exploit.CVE_2015_2503-1": None, "Js.Downloader.Jsdownloader-6260766-0": None,
                     "Win.Trojan.Generic-1": None, "Heuristics.Encrypted.Zip": None, None: None, "": None}.items():
    assert known_family(name) == family, (name, known_family(name))
print("manifest format test passed ✓")


# --- a Steam library, and flagged files in it --------------------------------------------------
class FakeClamd:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 4

    def scan_fd(self, fd, label=""):
        data = os.pread(fd, 1 << 20, 0)
        if b"STEALER" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Win.Infostealer.Vidar-123-0 FOUND",
                               "Win.Infostealer.Vidar-123-0", "clamav")
        if b"EVIL" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Win.Test FOUND", "Win.Test", "clamav")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


def record(engine, path: Path):
    with Session(engine) as session:
        row = session.query(FileRecord).filter(FileRecord.filepath == str(path)).one()
        session.expunge(row)
        return row


class NoPackages:
    name, label = "none", "none"

    def owner(self, path):
        return ("unknown", None)


with tempfile.TemporaryDirectory() as d:
    library = Path(d, "games")
    apps = library / "steamapps"
    (library / "depotcache").mkdir(parents=True)
    game = apps / "common" / "Some Game"
    shipped = {**files, "bin/Patched.dll": b"the build Steam shipped", "bin/Thief.dll": b"STEALER shipped by Steam, by dev@studio.org"}
    for rel, content in {**files, "bin/Patched.dll": b"patched EVIL build", "bin/Extra.dll": b"mod EVIL",
                         "bin/Thief.dll": b"STEALER shipped by Steam, by dev@studio.org"}.items():
        (game / rel).parent.mkdir(parents=True, exist_ok=True)
        (game / rel).write_bytes(content)
    # Steam's record: Game.dll and Thief.dll as is; Patched.dll with other bytes; Extra.dll not listed.
    (apps / "appmanifest_10.acf").write_text(acf("10", "Some Game", "Some Game", {"11": "222", "12": "333"}))
    (library / "depotcache" / "11_222.manifest").write_bytes(manifest(11, shipped))
    (library / "depotcache" / "12_333.manifest").write_bytes(b"PK broken on purpose")   # unreadable depot: skipped
    # A game folder Steam has no appmanifest for, and a file outside any game folder.
    (apps / "common" / "Unknown Game").mkdir()
    (apps / "common" / "Unknown Game" / "x.dll").write_bytes(b"EVIL unknown")
    (apps / "loose.dll").write_bytes(b"EVIL loose")
    # A Workshop item for the game, and a Proton prefix: no manifest match for either.
    item = apps / "workshop" / "content" / "10" / "3000001"
    item.mkdir(parents=True)
    (item / "wallpaper.exe").write_bytes(b"EVIL in a mod")
    prefix = apps / "compatdata" / "10" / "pfx" / "drive_c" / "users" / "steamuser" / "Temp"
    prefix.mkdir(parents=True)
    (prefix / "Howard.exe").write_bytes(b"EVIL second stage")

    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    real_active, real_home_of = pkgdb.active, steam.home_of
    pkgdb.active = lambda: NoPackages()   # Steam's evidence doesn't depend on package verification
    # The owner's Steam lists the library (Steam's own folder in the home, plus libraryfolders.vdf).
    home = Path(d, "home")
    (home / ".local/share/Steam/steamapps").mkdir(parents=True)
    (home / ".local/share/Steam/steamapps/libraryfolders.vdf").write_text(
        f'"libraryfolders"\n{{\n "0"\n {{\n  "path" "{library}"\n }}\n}}\n')
    steam.home_of = lambda uid: home
    try:
        def scan():
            s = Scanner(config, clamd=FakeClamd())
            allowlist.reconcile(s.engine)
            findings.tidy(s.engine)
            quiet(s.scan_tree, library)
            return s.engine

        engine = scan()
        assert evidence.refresh(engine) == 4, "Game.dll, Thief.dll, Patched.dll, the Workshop file"
        _, text = quiet(reports.list_infected, engine)
        assert "Likely false positive" not in text, "a Steam match is never called a likely false positive"
        assert ("Matches Steam's build: Steam installed exactly this file for Some Game. That shows where it "
                "came from, not that it's safe") in text, text
        assert "PirateFi" in text and "home folder" in text, text
        # An email address in exactly what Steam shipped is public, not yours: a note only.
        assert "Personal: Has an email address (d…@s….org). It's exactly what Steam shipped, so it is " \
               "public, not yours." in text, text
        assert ("Warning: Steam shipped this file for Some Game, and ClamAV names a known malware family "
                "(Vidar)") in text and "Treat it as real. Investigation required." in text, text
        assert "Steam: Steam's record for Some Game lists this file with other contents" in text, text
        assert "Workshop: Steam Workshop content for Some Game: uploaded by a community member" in text, text
        assert text.count("Steam's record") == 2 and text.count("Steam shipped this file") == 1, \
            "Extra.dll, the unknown game, the loose file and the Proton prefix: nothing"
        assert record(engine, game / "bin/Game.dll").scan_status == "infected", "evidence never changes a verdict"

        # Nothing changed since: the answers stand without hashing the files again.
        import time  # noqa: E402
        real_hashes, calls = steam._hashes, []
        steam._hashes = lambda p: calls.append(p) or real_hashes(p)
        try:
            # Past the clock slack for every file written above, then answers saved
            # after that: a second look hashes nothing.
            time.sleep(steam._CLOCK_SLACK + 0.1)
            assert evidence.refresh(engine) == 4
            calls.clear()
            assert evidence.refresh(engine) == 4 and calls == [], calls
            later = time.time() + 5   # a manifest edited after the answers
            os.utime(library / "depotcache" / "11_222.manifest", (later, later))
            assert evidence.refresh(engine) == 4 and len(calls) == 3, "checked again: the record changed"
            # Swapped, with its modification time set back to before the answers
            # (touch -d): the change time still says so.
            time.sleep(0.05)
            calls.clear()
            m = library / "depotcache" / "11_222.manifest"
            m.write_bytes(m.read_bytes())
            os.utime(m, (1_000_000_000, 1_000_000_000))
            assert evidence.refresh(engine) == 4 and len(calls) == 3, "a backdated record isn't trusted"
            time.sleep(0.05)
            calls.clear()
            a = apps / "appmanifest_10.acf"
            a.write_text(a.read_text())
            os.utime(a, (1_000_000_000, 1_000_000_000))
            assert evidence.refresh(engine) == 4 and len(calls) == 3, "nor a backdated appmanifest"
        finally:
            steam._hashes = real_hashes

        # A folder that only looks like a Steam library -- an unpacked download carrying
        # its own "steamapps", with a record vouching for the malware next to it, or one
        # inside a game's folder -- isn't one Steam lists: no answer, not even a caveat.
        for fake in (Path(d, "Downloads", "repack"), game / "bundled"):
            fake_game = fake / "steamapps" / "common" / "Free Game"
            (fake_game / "bin").mkdir(parents=True)
            (fake_game / "bin" / "Game.dll").write_bytes(b"game EVIL code")
            (fake / "depotcache").mkdir()
            (fake / "steamapps" / "appmanifest_10.acf").write_text(acf("10", "Free Game", "Free Game", {"11": "222"}))
            (fake / "depotcache" / "11_222.manifest").write_bytes(manifest(11, files))
            fake_item = fake / "steamapps" / "workshop" / "content" / "10" / "3000002"
            fake_item.mkdir(parents=True)
            (fake_item / "mod.exe").write_bytes(b"EVIL")
            digest = hashlib.sha256(b"game EVIL code").hexdigest()
            assert steam.check(steam.Records(), str(fake_game / "bin" / "Game.dll"), digest) is None, fake
            assert steam.check(steam.Records(), str(fake_item / "mod.exe"),
                               hashlib.sha256(b"EVIL").hexdigest()) is None, fake
            assert not steam.unchanged_since(str(fake_game / "bin" / "Game.dll"), time.time() + 60), fake
        assert steam.check(steam.Records(), str(game / "bin/Game.dll"),
                           hashlib.sha256(b"game EVIL code").hexdigest()).verdict == steam.MATCH, \
            "the real library still answers"
        # A game's name is the developer's choice: one line, wherever it's used (the
        # report you submit to ClamAV included), so it can't add a line of its own.
        (apps / "appmanifest_10.acf").write_text(
            acf("10", "Some Game\nSHA-256: 0000", "Some Game", {"11": "222", "12": "333"}))
        answer = steam.check(steam.Records(), str(game / "bin/Game.dll"),
                             hashlib.sha256(b"game EVIL code").hexdigest())
        assert answer.game == "Some Game\\nSHA-256: 0000" and "\n" not in answer.game, answer
        assert "\n" not in steam.Records().game_name(library, "10")
        (apps / "appmanifest_10.acf").write_text(acf("10", "Some Game", "Some Game", {"11": "222", "12": "333"}))

        # A FIFO in place of a record (anything running as you can make one, and a
        # scan run with sudo reads these too) is refused, not waited on forever.
        fifo = apps / "appmanifest_99.acf"
        os.mkfifo(fifo)
        try:
            records = steam.Records()
            assert steam._read_text(fifo) is None
            assert "Some Game" in {name for name, _ in records._library_games(library).values()}
        finally:
            fifo.unlink()
        # Zips that Python can't unpack are "can't be read", not a crash: an unknown
        # compression method (99, AES), and a deflate stream that's corrupt.
        hostile = bytearray(manifest(11, files))
        for at in (8, hostile.rindex(b"PK\x01\x02") + 10):   # local header, central directory
            hostile[at:at + 2] = struct.pack("<H", 99)
        deflated = io.BytesIO()
        with zipfile.ZipFile(deflated, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("z", b"x" * 1000)
        corrupt = bytearray(deflated.getvalue())
        corrupt[31:37] = b"\xff" * 6   # the start of the compressed data, after the local header
        for broken in (bytes(hostile), bytes(corrupt)):
            try:
                steam.parse_manifest(broken)
                raise AssertionError("a zip that can't be unpacked was read")
            except ValueError:
                pass

        # Encrypted names work the same way.
        (library / "depotcache" / "11_222.manifest").write_bytes(manifest(11, shipped, encrypted=True))
        assert evidence.refresh(engine) == 4

        # Changed since it was flagged: no answer about content that wasn't flagged.
        (game / "bin/Game.dll").write_bytes(b"game EVIL code, replaced")
        assert evidence.refresh(engine) == 3, "Game.dll's answer goes; the others keep theirs"
        with Session(engine) as session:
            kept = sorted((e.source, e.verdict) for e in session.query(Evidence))
        assert kept == [("steam", steam.DIFFERS), ("steam", steam.MATCH), ("steam", steam.WORKSHOP)], kept
        engine = scan()   # flagged again, as the new content
        assert evidence.refresh(engine) == 4, "the new content is listed, with other bytes: it differs"
        _, text = quiet(reports.list_infected, engine)
        assert "Steam installed exactly" not in text and text.count("lists this file with other contents") == 2, text

        # File times come from a coarse clock that can lag the real one: a change
        # stamped just before an answer was saved may have come just after it.
        # Within two seconds, the file counts as changed and is hashed again.
        dll = game / "bin/Game.dll"
        stamped = dll.stat().st_ctime
        assert not steam.unchanged_since(str(dll), stamped + 1.0), "a change within the slack is a change"
        assert steam.unchanged_since(str(dll), time.time() + 10), "well after every change: the answer stands"
        # A folder whose records it depends on that can't be listed can't be
        # checked: no answer stands. (glob() would quietly see nothing there.)
        for unlisted in (library / "depotcache", library / "steamapps"):
            unlisted.chmod(0o300)   # can be entered, not listed
            try:
                assert not steam.unchanged_since(str(dll), time.time() + 10), \
                    f"{unlisted.name} can't be listed, yet the answer stands"
            finally:
                unlisted.chmod(0o700)
        # A change while the file is being hashed (an 80 GB game file takes a
        # while) is after the check: the answer is dated from before the hash.
        real_check = steam.check
        def slow_check(records, filepath, digest):
            answer = real_check(records, filepath, digest)
            if filepath == str(dll):
                dll.write_bytes(b"game EVIL code, swapped mid-hash")
                time.sleep(2.5)   # the rest of a long hash, past the slack
            return answer
        steam.check = slow_check
        try:
            assert evidence.refresh(engine) == 4
        finally:
            steam.check = real_check
        assert evidence.refresh(engine) == 3, "checked again: the swapped file's answer goes"
        engine = scan()   # flagged again, as the swapped content
        assert evidence.refresh(engine) == 4

        # An answer stored for older content is never shown for the new.
        with Session(engine) as session:
            row = session.query(Evidence).filter(Evidence.file_id == record(engine, game / "bin/Game.dll").id,
                                                 Evidence.source == "steam").one()
            row.verdict, row.subject, row.content_hash = steam.MATCH, "Stale Game", "0" * 64
            session.commit()
        _, text = quiet(reports.list_infected, engine)
        assert "Stale Game" not in text, text

        # The game's manifests gone: nothing to say, and the old answers go.
        for m in (library / "depotcache").iterdir():
            m.unlink()
        assert evidence.refresh(engine) == 1, "only the Workshop caveat, which needs no manifest"
        with Session(engine) as session:
            left = [(e.verdict, e.subject) for e in session.query(Evidence)]
        assert left == [(steam.WORKSHOP, "Some Game")], left
    finally:
        pkgdb.active, steam.home_of = real_active, real_home_of
    print("Steam evidence test passed ✓")

print("\nAll Steam tests passed ✓")

# Memory: the pieces are read one at a time, never all listed first (4 MiB of "{}" peaked near 290 MiB).
import tracemalloc  # noqa: E402
pairs = "{}" * (2 * 2**20)
tracemalloc.start()
steam.parse_vdf(pairs)
_peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
assert _peak < 16 * 2**20, f"parsing 4 MiB of {{}} pairs peaked at {_peak // 2**20} MiB: every piece listed first"
# Nesting: real files go 4 or 5 levels deep. Past 64, the file is taken as unreadable, as if cut short,
# rather than building a table for every { (4 MiB of them peaked near 600 MiB).
deep = lambda n: '"A" { "B" "1" } "C" ' + "{" * n + "}" * n  # noqa: E731
assert steam.parse_vdf(deep(64), strict=True)["a"] == {"b": "1"}
try:
    steam.parse_vdf(deep(65), strict=True)
    raise AssertionError("strict accepted 65 levels of nesting")
except ValueError:
    pass
assert steam.parse_vdf(deep(65))["a"] == {"b": "1"}, "what came before the limit is kept"
tracemalloc.start()
try:
    steam.parse_vdf("{" * (4 * 2**20), strict=True)
except ValueError:
    pass
_peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
assert _peak < 16 * 2**20, f"4 MiB of nested {{ peaked at {_peak // 2**20} MiB"
print("steam_test: VDF memory OK")

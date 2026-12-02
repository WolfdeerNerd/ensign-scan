"""Findings, engines and evidence: the groundwork for more than one engine
and for second opinions on false positives (0.10.0).

Checked here:

  * a database from 0.9.x is upgraded: old allowances become ClamAV's, and
    its YARA sweep hits get their own engine;
  * an allowance covers only its own engine: the same content and signature
    found by the sweep's YARA pass is still flagged;
  * each hit is a finding, closed when a scan finds nothing or the content
    changes, and kept in line with allowances at the start of a run;
  * package evidence is shown with a flagged file, only for the content it
    was checked against, and an unchanged package file is labelled a
    likely false positive -- and is still flagged.

Runs anywhere: clamd is a stand-in, and so is the package manager.

    python3 tests/findings_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import allowlist, evidence, findings, pkgdb, reports  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import DATA_VERSION, make_engine  # noqa: E402
from ensign_scan.models import (  # noqa: E402
    ENGINE_CLAMAV_YARA,
    Allowance,
    AllowedFolder,
    Evidence,
    FileRecord,
    Finding,
    ScanStatus,
)
from ensign_scan.scanner import Scanner  # noqa: E402


import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd


class FakeClamd:
    """Flags EVIL as Test.Evil. Content containing YARA is reported as found
    by the sweep's YARA pass instead (the same signature name), which is
    how a second engine's hit reaches the scanner."""
    def __init__(self):
        self.version = 27000
        self.down = False   # every scan errors: clamd stopped answering

    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def supports_fildes(self):
        return True

    def signature_version(self):
        return self.version

    def max_threads(self):
        return 4

    def scan_fd(self, fd, label=""):
        data = os.pread(fd, 1 << 20, 0)
        if self.down:
            return ScanOutcome(ScanStatus.ERROR, f"{label}: clamd stopped answering")
        if b"BROKEN" in data:
            return ScanOutcome(ScanStatus.ERROR, f"{label}: clamd stopped answering")
        if b"NONAME" in data:   # a hit ClamAV gave no signature name for
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: FOUND", None)
        if b"EVIL" in data:
            engine = ENGINE_CLAMAV_YARA if b"YARA" in data else "clamav"
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil", engine)
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    """Run fn with its output captured; line breaks folded into spaces."""
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


def record(engine, name):
    with Session(engine) as session:
        row = session.query(FileRecord).filter(FileRecord.filepath.like(f"%/{name}")).one()
        session.expunge(row)
        return row


def finding_states(engine, name):
    row = record(engine, name)
    with Session(engine) as session:
        return sorted((f.engine, f.signature, f.state) for f in
                      session.query(Finding).filter(Finding.file_id == row.id))


yes = lambda prompt: True  # noqa: E731

# --- upgrading a 0.9.x database ---------------------------------------------------------------
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "system.db")
    old = sqlite3.connect(path)
    # The tables as 0.9.1 made them (only what the upgrade touches).
    old.executescript("""
        CREATE TABLE files (id INTEGER NOT NULL, filepath VARCHAR NOT NULL, filename VARCHAR NOT NULL,
            file_hash VARCHAR NOT NULL, file_size INTEGER, mtime_ns INTEGER, ctime_ns INTEGER,
            sig_version INTEGER, scan_status VARCHAR, scan_result TEXT, threat_name TEXT,
            format_mismatch TEXT, last_scanned DATETIME, created_at DATETIME, updated_at DATETIME,
            PRIMARY KEY (id), UNIQUE (filepath));
        CREATE TABLE allowances (id INTEGER NOT NULL, file_hash VARCHAR NOT NULL,
            threat_name TEXT NOT NULL, filepath VARCHAR NOT NULL, allowed_at DATETIME NOT NULL,
            PRIMARY KEY (id), UNIQUE (file_hash, threat_name));
        CREATE INDEX ix_allowances_file_hash ON allowances (file_hash);
        CREATE TABLE allowed_folders (id INTEGER NOT NULL, folder VARCHAR NOT NULL,
            threat_name TEXT NOT NULL, allowed_at DATETIME NOT NULL, last_allowed_at DATETIME NOT NULL,
            PRIMARY KEY (id), UNIQUE (folder, threat_name));
        INSERT INTO files (id, filepath, filename, file_hash, scan_status, scan_result,
            threat_name) VALUES (1, '/data/a.bin', 'a.bin', 'aa', 'infected', '/data/a.bin: X FOUND', 'X');
        INSERT INTO files (id, filepath, filename, file_hash, scan_status, scan_result,
            threat_name) VALUES (2, '/data/huge.img', 'huge.img', 'bb', 'infected',
            'sweep: Y FOUND at 1 GiB by YARA, using Ensign''s translation', 'Y');
        INSERT INTO files (id, filepath, filename, file_hash, scan_status, scan_result)
            VALUES (3, '/data/ok.txt', 'ok.txt', 'cc', 'clean', 'OK');
        INSERT INTO allowances VALUES (1, 'bb', 'Y', '/data/huge.img', '2026-01-01 00:00:00');
        INSERT INTO allowed_folders VALUES (1, '/games', 'Z', '2026-01-01 00:00:00',
            '2026-01-01 00:00:00');
        PRAGMA user_version = 2;
    """)
    old.commit()
    old.close()

    engine = make_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        allowance = session.query(Allowance).one()
        assert (allowance.file_hash, allowance.threat_name, allowance.engine) == ("bb", "Y", "clamav")
        assert session.query(AllowedFolder).one().engine == "clamav"
        engines = {r.filepath: r.threat_engine for r in session.query(FileRecord)}
        assert engines == {"/data/a.bin": None, "/data/huge.img": ENGINE_CLAMAV_YARA,
                           "/data/ok.txt": None}, engines
        made = sorted((f.file_id, f.engine, f.signature, f.state) for f in session.query(Finding))
        assert made == [(1, "clamav", "X", "open"), (2, ENGINE_CLAMAV_YARA, "Y", "open")], made
    raw = sqlite3.connect(path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == DATA_VERSION
    leftovers = [r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE name LIKE '%before%'")]
    assert not leftovers, leftovers
    raw.close()
    # The old allowance was ClamAV's; the YARA pass's hit on that content isn't covered by it.
    assert allowlist.orphaned(engine) == set()
    assert ("bb", "Y", ENGINE_CLAMAV_YARA) not in allowlist.allowed_keys(engine)
    engine.dispose()
    make_engine(f"sqlite:///{path}").dispose()   # a second start changes nothing, and doesn't fail
    print("upgrade from 0.9.x test passed ✓")

# --- the table rebuild is all or nothing --------------------------------------------------------
from sqlalchemy import create_engine  # noqa: E402

from ensign_scan import db as db_module  # noqa: E402
from ensign_scan.models import Base  # noqa: E402

OLD_ALLOWANCES = """
    CREATE TABLE allowances (id INTEGER NOT NULL, file_hash VARCHAR NOT NULL,
        threat_name TEXT NOT NULL, filepath VARCHAR NOT NULL, allowed_at DATETIME NOT NULL,
        PRIMARY KEY (id), UNIQUE (file_hash, threat_name));
    INSERT INTO allowances VALUES (1, 'aa', 'X', '/data/a.bin', '2026-01-01 00:00:00');
"""
with tempfile.TemporaryDirectory() as d:
    path = Path(d, "decisions.db")
    with sqlite3.connect(path) as c:
        c.executescript(OLD_ALLOWANCES)
    c.close()
    engine = create_engine(f"sqlite:///{path}")
    table = Base.metadata.tables["allowances"]
    real_create = table.create

    def power_cut(*args, **kwargs):
        raise RuntimeError("power cut")
    table.create = power_cut   # after the rename, before the copy
    try:
        with engine.begin() as conn:
            db_module.upgrade_decision_tables(conn)
        raise AssertionError("expected the simulated crash")
    except RuntimeError:
        pass
    finally:
        table.create = real_create
    engine.dispose()
    with sqlite3.connect(path) as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        rows = c.execute("SELECT file_hash, threat_name FROM allowances").fetchall()
    c.close()
    assert names == {"allowances"} and rows == [("aa", "X")], \
        f"a crash mid-rebuild must leave the table as it was: {names} {rows}"

    # A rebuild left half done (by a build without this fix): finished, nothing lost.
    with sqlite3.connect(path) as c:
        c.execute("ALTER TABLE allowances RENAME TO allowances_before_engine")
    c.close()
    engine = make_engine(f"sqlite:///{path}")   # create_all makes an empty new table first
    with Session(engine) as session:
        got = [(a.file_hash, a.threat_name, a.engine) for a in session.query(Allowance)]
    engine.dispose()
    assert got == [("aa", "X", "clamav")], got
    with sqlite3.connect(path) as c:
        assert not c.execute("SELECT name FROM sqlite_master WHERE name LIKE '%before_engine'").fetchall()
    c.close()
    print("all-or-nothing rebuild test passed ✓")

# --- engines, findings and evidence during runs ------------------------------------------------
with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    (tree / "asset.dat").write_bytes(b"game data EVIL bytes")
    (tree / "yara.dat").write_bytes(b"game data EVIL bytes, YARA")
    (tree / "pkg.so").write_bytes(b"library EVIL bytes")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    max_workers=2, rescan_after_signature_updates=1)
    clamd = FakeClamd()

    def scan():
        s = Scanner(config, clamd=clamd)  # a fresh Scanner per run, like the CLI
        allowlist.reconcile(s.engine)
        findings.tidy(s.engine)
        quiet(s.scan_tree, tree)
        quiet(s.rescan_infected)
        return s

    engine = scan().engine
    assert record(engine, "yara.dat").threat_engine == ENGINE_CLAMAV_YARA
    assert record(engine, "asset.dat").threat_engine is None, "NULL means ClamAV, as before"
    assert finding_states(engine, "asset.dat") == [("clamav", "Test.Evil", "open")]
    assert finding_states(engine, "yara.dat") == [(ENGINE_CLAMAV_YARA, "Test.Evil", "open")]

    # Allowing asset.dat covers ClamAV's hit. yara.dat has the same signature
    # name from another engine: allowing one never covers the other.
    ok, out = quiet(allowlist.allow, engine, str(tree / "asset.dat"), yes)
    assert ok, out
    ok, out = quiet(allowlist.allow, engine, str(tree / "yara.dat"), yes)
    assert ok and "Found by:" in out, out
    with Session(engine) as session:
        keys = {(a.threat_name, a.engine) for a in session.query(Allowance)}
    assert keys == {("Test.Evil", "clamav"), ("Test.Evil", ENGINE_CLAMAV_YARA)}, keys
    ok, _ = quiet(allowlist.unallow, engine, str(tree / "yara.dat"))
    assert ok
    scan()
    assert record(engine, "asset.dat").scan_status == "allowed"
    assert record(engine, "yara.dat").scan_status == "infected", "the other engine's hit stays flagged"
    assert finding_states(engine, "asset.dat") == [("clamav", "Test.Evil", "allowed")]
    # A folder allowance is per engine too, and says whose hits it covers.
    mixed = tree / "mixed"
    mixed.mkdir()
    (mixed / "a.dat").write_bytes(b"EVIL in a folder")
    (mixed / "b.dat").write_bytes(b"EVIL in a folder, YARA")
    scan()
    allowed_now, out = quiet(allowlist.allow_folder, engine, str(mixed), "Test.Evil", yes)
    assert allowed_now == 2 and "Found by:" in out and "(1)" in out, out
    with Session(engine) as session:
        folder_rows = {r.engine for r in session.query(AllowedFolder)}
    assert folder_rows == {"clamav", ENGINE_CLAMAV_YARA}, folder_rows
    for child in mixed.iterdir():
        child.unlink()
    mixed.rmdir()
    print("an allowance covers only its own engine test passed ✓")

    # Content changes: the old finding is gone, a new one is about the new content.
    (tree / "asset.dat").write_bytes(b"game data, now harmless")
    scan()
    assert record(engine, "asset.dat").scan_status == "clean"
    assert finding_states(engine, "asset.dat") == [("clamav", "Test.Evil", "gone")]
    (tree / "asset.dat").write_bytes(b"game data EVIL again, other bytes")
    scan()
    assert finding_states(engine, "asset.dat") == [("clamav", "Test.Evil", "gone"),
                                                  ("clamav", "Test.Evil", "open")]
    # Changed content that couldn't be scanned: the old finding was about
    # other content, so it's closed, even though no new verdict replaces it.
    (tree / "asset.dat").write_bytes(b"BROKEN content now")
    scan()
    assert record(engine, "asset.dat").scan_status == "error"
    assert all(state == "gone" for *_, state in finding_states(engine, "asset.dat")), \
        finding_states(engine, "asset.dat")
    (tree / "asset.dat").write_bytes(b"game data EVIL again, other bytes")   # the earlier content
    scan()
    assert finding_states(engine, "asset.dat") == [("clamav", "Test.Evil", "gone"),
                                                  ("clamav", "Test.Evil", "open")], \
        "the same content flagged again reopens its finding"
    # A hit with no signature name is allowed as "Unknown", the file included.
    (tree / "noname.dat").write_bytes(b"NONAME hit")
    scan()
    ok, out = quiet(allowlist.allow, engine, str(tree / "noname.dat"), yes)
    assert ok and record(engine, "noname.dat").scan_status == "allowed", out
    (tree / "noname.dat").unlink()
    with Session(engine) as session:
        session.query(FileRecord).filter(FileRecord.filepath.like("%/noname.dat")).delete()
        session.query(Allowance).filter(Allowance.threat_name == "Unknown").delete()
        session.commit()
    # The engine shown comes from the database, so it's escaped like a name.
    with Session(engine) as session:
        session.query(FileRecord).filter(FileRecord.filepath.like("%/yara.dat")).update(
            {FileRecord.threat_engine: "x\x1b]0;pwned\x07"}, synchronize_session=False)
        session.commit()
    _, text = quiet(reports.list_infected, engine)
    assert "\x1b" not in text and "Found by:" in text, repr(text)
    # A deleted file's findings are tidied away with its record.
    # --- a check that errors never clears a hit (the content is unchanged) -------------------
    ssh = tree / ".ssh"
    ssh.mkdir()
    (ssh / "id_ed25519").write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\nEVIL\n")
    scan()
    key_record = record(engine, "id_ed25519")
    assert key_record.scan_status == "infected" and key_record.file_hash, \
        "an infected credential file keeps its hash"
    clamd.down = True
    _, printed = quiet(scan().rescan_infected)
    for name in ("asset.dat", "id_ed25519", "yara.dat"):
        kept = record(engine, name)
        assert kept.scan_status == "infected" and kept.last_error, (name, kept.scan_status)
    assert record(engine, "id_ed25519").file_hash == key_record.file_hash, \
        "the credential file's hash isn't wiped by the error"
    assert ("clamav", "Test.Evil", "open") in finding_states(engine, "asset.dat")
    assert "its earlier hit stands" in printed, printed
    _, text = quiet(reports.list_infected, engine)
    assert "Last check: Couldn't be checked again" in text, text
    clamd.down = False
    scan()
    assert record(engine, "asset.dat").last_error is None, "cleared by the next answer"
    assert record(engine, "asset.dat").scan_status == "infected"
    (ssh / "id_ed25519").unlink()
    ssh.rmdir()
    # An allowed file that changed, then couldn't be read (a passing read
    # error, so nothing else about it changes when it's readable again): its
    # allowed verdict stands for now, but the change isn't forgotten.
    # Allowed files aren't checked every run, so the size and times it was
    # allowed with are kept, and the next run scans the change.
    import errno

    from ensign_scan import scanner as scanner_mod
    swapped = tree / "swapped.dat"
    swapped.write_bytes(b"allowed EVIL bytes")
    scan()
    ok, _ = quiet(allowlist.allow, engine, str(swapped), yes)
    assert ok
    swapped.write_bytes(b"other EVIL bytes, never allowed")
    real_open = scanner_mod.open_for_scan

    def failing_open(path, *args, **kwargs):
        if Path(path).name == "swapped.dat":
            raise OSError(errno.EIO, "Input/output error")
        return real_open(path, *args, **kwargs)
    scanner_mod.open_for_scan = failing_open
    try:
        scan()
    finally:
        scanner_mod.open_for_scan = real_open
    assert record(engine, "swapped.dat").scan_status == "allowed"
    assert record(engine, "swapped.dat").last_error
    scan()
    assert record(engine, "swapped.dat").scan_status == "infected", \
        "the change made before the read error was never scanned"
    swapped.unlink()
    print("an error keeps the earlier verdict test passed ✓")

    # --purge-missing deletes them with the record, at once: SQLite can give
    # the deleted record's id to the next new file.
    (tree / "yara.dat").unlink()
    quiet(Scanner(config, clamd=clamd).purge_missing)
    with Session(engine) as session:
        assert session.query(Finding).filter(Finding.engine == ENGINE_CLAMAV_YARA).count() == 0
    # And a record deleted some other way: tidied at the start of the next run.
    (tree / "gone.dat").write_bytes(b"EVIL to be removed")
    scan()
    (tree / "gone.dat").unlink()
    with Session(engine) as session:
        session.query(FileRecord).filter(FileRecord.filepath.like("%/gone.dat")).delete()
        session.commit()
    scan()
    with Session(engine) as session:
        known = {r.id for r in session.query(FileRecord)}
        assert {f.file_id for f in session.query(Finding)} <= known
    # One Scanner for both runs: the set of files with findings it keeps
    # (scanner._has_findings) learns about a hit found during its own run.
    same = Scanner(config, clamd=clamd)
    (tree / "late.dat").write_bytes(b"EVIL found late")
    quiet(same.scan_tree, tree)
    (tree / "late.dat").write_bytes(b"harmless now")
    quiet(same.scan_tree, tree)
    assert finding_states(engine, "late.dat") == [("clamav", "Test.Evil", "gone")], \
        finding_states(engine, "late.dat")
    (tree / "late.dat").unlink()
    quiet(same.purge_missing)
    print("finding lifecycle test passed ✓")

    # --- evidence: what the package manager says, never a verdict --------------------------------
    class FakeBackend:
        name, label = "pacman", "pacman"

        def owner(self, path):   # the report's Context line asks this when there's no evidence
            return ("unowned", None)
    answers = {str(tree / "pkg.so"): (pkgdb.FROM_PACKAGE, "libfoo"),
               str(tree / "asset.dat"): (pkgdb.MODIFIED, "game-data")}
    real_active, real_origins, real_held = pkgdb.active, pkgdb.origins, evidence._held_by_root
    pkgdb.active = lambda: FakeBackend()
    pkgdb.origins = lambda paths, backend=None: {p: answers.get(p, (pkgdb.UNOWNED, None)) for p in paths}
    try:
        # Not root-held: anyone who can write there could swap the file around the
        # package manager's check, so "unchanged since installed" isn't kept.
        assert not evidence._held_by_root(str(tree / "pkg.so")), "a temporary file isn't root's"
        assert evidence.refresh(engine) == 2
        with Session(engine) as session:
            verdicts = {e.subject: e.verdict for e in session.query(Evidence)}
        assert verdicts == {"libfoo": pkgdb.OWNED, "game-data": pkgdb.MODIFIED}, verdicts
        _, text = quiet(reports.list_infected, engine)
        assert "Likely false positive" not in text, text
        assert "Belongs to the package libfoo; it couldn't be compared" in text, text
        # Files under /usr belong to root, as do the folders above them (when root can't
        # write here, this machine is set up as most are). Through a symlink too.
        system_file = os.path.realpath(_sys_path.executable)
        if os.geteuid() != 0 and os.stat(system_file).st_uid == 0:
            assert evidence._held_by_root(system_file), system_file
        link = tree / "link-to-system"
        link.symlink_to(Path(system_file).parent)
        assert not evidence._held_by_root(str(link / Path(system_file).name)), \
            "a folder in the name that someone else can change"
        link.unlink()
        assert not evidence._held_by_root("relative/path"), "only absolute paths"

        # As if the files were root's, from here on.
        evidence._held_by_root = lambda filepath: True
        assert evidence.refresh(engine) == 2
        _, text = quiet(reports.list_infected, engine)
        assert "Likely false positive: Installed by the package libfoo, and unchanged since" in text and "AUR" in text, text
        assert "differs from what it installed" in text, text
        assert record(engine, "pkg.so").scan_status == "infected", "evidence never changes a verdict"
        assert "not owned by any" not in text, "the Context line doesn't repeat the package"

        # The package manager checks the file on disk now. If that isn't the
        # flagged content any more, its answer isn't kept for that content.
        (tree / "pkg.so").write_bytes(b"library EVIL bytes, replaced")
        evidence.refresh(engine)
        with Session(engine) as session:
            assert {e.subject for e in session.query(Evidence)} == {"game-data"}, \
                "an answer about other content than what was flagged"
        answers[str(tree / "pkg.so")] = (pkgdb.FROM_PACKAGE, "libfoo")

        # Evidence is about the content it was checked against.
        assert evidence.refresh(engine) == 1   # pkg.so not scanned again yet: still not kept
        scan()
        _, text = quiet(reports.list_infected, engine)
        assert "libfoo" not in text, "an answer about other content isn't shown"
        assert "not owned by any pacman package" in text, "Context asks again instead"
        # Asked again: the package manager no longer vouches for it, so the old answer goes.
        answers[str(tree / "pkg.so")] = (pkgdb.UNOWNED, None)
        evidence.refresh(engine)
        with Session(engine) as session:
            sources = {(e.subject, e.verdict) for e in session.query(Evidence)}
        assert sources == {("game-data", pkgdb.MODIFIED)}, sources

        # An answer stored for older content is never shown for the new.
        with Session(engine) as session:
            session.add(Evidence(file_id=record(engine, "pkg.so").id, source="package",
                                 verdict=pkgdb.FROM_PACKAGE, subject="stale-pkg", content_hash="0" * 64))
            session.commit()
        _, text = quiet(reports.list_infected, engine)
        assert "stale-pkg" not in text, text

        # Verification off: nothing is asked, and nothing stored is touched.
        FakeBackend.name = "none"
        assert evidence.refresh(engine) == 0
    finally:
        pkgdb.active, pkgdb.origins, evidence._held_by_root = real_active, real_origins, real_held
    print("package evidence test passed ✓")

print("\nAll findings tests passed ✓")

"""triage: everything Ensign knows about one file, worked out fresh.

Checked here:

  * coverage, detection, origin and the assessment are worked out for any
    file with a record: clean, flagged, allowed, not fully scanned, swept;
  * the file is checked again first; a detection newer signatures dropped
    is called most likely fixed;
  * a known malware family's name is "treat it as real", even with an
    origin that vouches for the file;
  * a package that installed exactly this content makes it a likely false
    positive; a changed package file, or Steam's exact build, doesn't;
  * a file changed since its scan gets no verdict;
  * without clamd, the answer comes from the record, and says so;
  * --json: one list, the same facts, nothing else on stdout.

Runs anywhere: clamd is a stand-in that flags content containing "EVIL".

    python3 tests/triage_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import errno  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import pkgdb, triage  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd


class FakeClamd:
    def __init__(self):
        self.name = "Test.Evil"
        self.fixed = False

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
        if b"EVIL" in data and not self.fixed:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: {self.name} FOUND", self.name)
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


def set_record(engine, path, **fields):
    with Session(engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).one()
        for key, value in fields.items():
            setattr(record, key, value)
        session.commit()


with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    flagged, clean = tree / "plugin.dll", tree / "notes.txt"
    flagged.write_bytes(b"MZ example plugin, EVIL-looking bytes")
    clean.write_bytes(b"nothing here")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    clamd = FakeClamd()
    s = Scanner(config, clamd=clamd)
    quiet(s.scan_tree, tree)

    # --- no record --------------------------------------------------------------------------
    res, said = quiet(triage.triage, s, str(tree / "never.bin"))
    assert res is None and "Scan it first" in said, said

    # --- clean: scanned whole, nothing found ---------------------------------------------------
    res, _ = quiet(triage.triage, s, str(clean))
    assert res.coverage.level == triage.SCANNED and res.detection is None
    assert res.verdict == triage.NOTHING_FOUND and res.recheck.ran and res.recheck.status == "clean"
    assert res.origin == [], "origin is asked only about flagged files"
    print("clean file test passed ✓")

    # --- flagged, nothing vouches for it: needs investigation ----------------------------------
    res, _ = quiet(triage.triage, s, str(flagged))
    assert res.detection.signature == "Test.Evil" and res.detection.engine == "clamav"
    assert res.recheck.status == "infected" and res.recheck.signature == "Test.Evil"
    assert res.verdict == triage.INVESTIGATE, res
    assert any("vouches" in r for r in res.reasons), res.reasons
    print("flagged file test passed ✓")

    # --- a read error after the file opened: answered from the record, not a crash -------------
    from ensign_scan import fpreport as fpreport_mod
    real_hashes = fpreport_mod._hashes

    def failing_read(fd):
        raise OSError(errno.EIO, "Input/output error")

    fpreport_mod._hashes = failing_read
    try:
        try:
            res, _ = quiet(triage.triage, s, str(flagged))
        except OSError as exc:
            raise AssertionError(f"a read error after the file opened ended triage: {exc}") from None
    finally:
        fpreport_mod._hashes = real_hashes
    assert not res.read_now and not res.recheck.ran, res.recheck
    assert res.recheck.how == "couldn't read it just now: Input/output error", res.recheck
    assert res.detection.signature == "Test.Evil", "the record still answers"
    print("read error test passed ✓")

    # --- the signature: found in ClamAV's databases, and where it matched ------------------------
    dbdir = Path(d, "clamav")
    dbdir.mkdir()
    (dbdir / "local.ndb").write_text("Test.Evil:0:*:4556494c\n")   # "EVIL"
    s._rules_db_dir = lambda: dbdir
    res, said = quiet(triage.triage, s, str(flagged))
    part = res.signature.parts[0]
    assert res.signature.found and part.total == 1, res.signature
    assert part.matches[0].offset == flagged.read_bytes().index(b"EVIL"), part
    _, said = quiet(triage.show, res)
    assert "byte pattern, from local.ndb" in said and "|EV·IL" in said, said
    assert "is a break Ensign adds inside the signature's own text" in said, said
    data = res.to_dict()
    assert data["signature"]["parts"][0]["matches"][0]["offset"] == part.matches[0].offset

    # --- the evidence is about the content triage hashed, whatever happens at the path -----------
    # origin() runs after the hash and before the signature and personal checks: a swap there
    # is a swap between the two looks at the file.
    import signal
    original = b"MZ swapped-test " + b"AKIA" + b"Z" * 16 + b" then EVIL"
    other = b"MZ other content, no key ...... EVIL"
    real_origin = triage.origin

    def triage_with(swap):
        flagged.write_bytes(original)
        quiet(s.scan_tree, tree)

        def swapping(path, sha256, unchecked=None):
            swap()
            return real_origin(path, sha256, unchecked)
        triage.origin = swapping
        signal.alarm(20)   # a path re-opened as a FIFO would wait forever
        try:
            return quiet(triage.triage, s, str(flagged))[0]
        finally:
            signal.alarm(0)
            triage.origin = real_origin
            if flagged.is_fifo():
                flagged.unlink()

    def renamed_in(content):
        def swap():
            Path(d, "new").write_bytes(content)
            os.rename(Path(d, "new"), flagged)
        return swap

    res = triage_with(renamed_in(other))
    assert res.sha256 == hashlib.sha256(original).hexdigest()
    assert res.signature.parts[0].matches[0].offset == original.index(b"EVIL"), \
        "another file renamed into place: the evidence is still about the triaged content"
    assert res.personal is not None and res.personal.sha256 == res.sha256 and res.personal.found, res.personal

    def fifo_in():
        os.mkfifo(Path(d, "pipe"))
        os.rename(Path(d, "pipe"), flagged)
    res = triage_with(fifo_in)
    assert res.signature.parts[0].matches[0].offset == original.index(b"EVIL"), "a FIFO renamed in: no hang"

    def written_over():
        with open(flagged, "r+b") as fh:
            fh.write(other)
    res = triage_with(written_over)
    assert not any(p.matches for p in res.signature.parts) and "changed" in (res.signature.note or ""), \
        f"the same file changed in place: nothing shown as its matches: {res.signature}"
    assert res.personal is None or res.personal.sha256 == res.sha256, \
        "the personal check never describes other content than the hash shown"

    # Too large to read into memory: searched where it is, so a change in place is caught by
    # its change times instead of its hash.
    from ensign_scan import sigmatch, yaraengine
    real_read_whole = sigmatch.read_whole
    sigmatch.read_whole = lambda size: False
    try:
        res = triage_with(lambda: None)
        if yaraengine.find() is not None:
            assert res.signature.parts[0].matches[0].offset == original.index(b"EVIL"), "unchanged: shown"
        else:   # searching a file where it is needs yara-x (the distro jobs have none): said, not guessed
            part = res.signature.parts[0]
            assert not part.searched and part.note == "Not searched without yara-x.", part
        res = triage_with(written_over)
        assert not any(p.matches for p in res.signature.parts) and res.signature.note == sigmatch.CHANGED, \
            f"changed in place, searched where it is: nothing shown as its matches: {res.signature}"
    finally:
        sigmatch.read_whole = real_read_whole
    flagged.write_bytes(b"MZ example plugin, EVIL-looking bytes")
    quiet(s.scan_tree, tree)
    print("evidence from the triaged content test passed ✓")

    # --- a personal check that couldn't run is said, with why: never left silent ----------------
    # (silence reads like a check that found nothing, which "none of what Ensign looks for" says)
    from ensign_scan import personal, triagereport
    real_check = personal.check

    def refused(path, limit=None):
        raise PermissionError(13, "Permission denied")

    def about_other_content(path, limit=None):
        found = real_check(path, limit)
        found.sha256 = "0" * 64
        return found

    netrc = tree / ".netrc"   # personal by what it is: a credential store
    netrc.write_bytes(b"EVIL machine example.com")
    quiet(s.scan_tree, tree)
    cases = [(flagged, refused, "it couldn't be opened (Permission denied)"),
             (flagged, about_other_content, "it changed while it was being checked"),
             (netrc, refused, "it couldn't be opened (Permission denied)")]
    try:
        for target, check, why in cases:
            personal.check = check
            res, _ = quiet(triage.triage, s, str(target))
            _, said = quiet(triage.show, res)
            assert f"not checked: {why}".lower() in said.lower(), \
                f"{target.name}: a check that didn't run is said: {said}"
            assert res.personal is None and res.personal_unchecked == why, (target, res.personal_unchecked)
            assert "none of what Ensign looks for" not in said, said
            if target == netrc:
                assert "a credential store" in said, "still personal by what it is, and said so"
            assert res.to_dict()["personal_unchecked"] == why
            data = triagereport.build(res, "test")
            assert data["personal_not_checked"] == why and data["personal_information"] is None, data
            assert f"- Not checked: {why}." in triagereport.markdown(data)
    finally:
        personal.check = real_check
    res, said = quiet(triage.triage, s, str(flagged))
    assert res.personal is not None and res.personal_unchecked is None, "checked: nothing to explain"
    netrc.unlink()
    quiet(s.scan_tree, tree)
    print("personal check not run test passed ✓")
    assert "raw" not in data["signature"]["parts"][0], "what searching needs stays out of the JSON"
    print("signature location test passed ✓")

    # --- personal information: found, said, never printed ----------------------------------------
    from ensign_scan import personal  # noqa: E402
    real_you = personal._you
    personal._you = lambda: {"username": ("your username", b"example")}
    try:
        clean.write_bytes(b"settings of example")
        set_record(s.engine, clean, file_hash=hashlib.sha256(clean.read_bytes()).hexdigest())
        res, _ = quiet(triage.triage, s, str(clean))
        assert [f.kind for f in res.personal.found] == ["username"], res.personal
        _, said = quiet(triage.show, res)
        assert "Personal: ┃ PERSONAL INFORMATION IN THIS FILE ┃ Yours: your username (once)." in said and "not a guarantee" in said, said
        assert "example" not in res.to_dict()["personal"]["found"][0]["label"]
        clean.write_bytes(b"nothing here")
        set_record(s.engine, clean, file_hash=hashlib.sha256(b"nothing here").hexdigest())
        res, _ = quiet(triage.triage, s, str(clean))
        _, said = quiet(triage.show, res)
        assert "none of what Ensign looks for" in said, "never 'nothing personal'"
    finally:
        personal._you = real_you
    print("personal information test passed ✓")

    # --- newer signatures no longer flag it: most likely fixed --------------------------------
    clamd.fixed = True
    res, _ = quiet(triage.triage, s, str(flagged))
    assert res.verdict == triage.LIKELY_FALSE_POSITIVE and "no longer flags" in res.reasons[0], res.reasons
    clamd.fixed = False
    print("fixed detection test passed ✓")

    # --- origin: what the package manager says decides a lot ---------------------------------
    from ensign_scan import evidence
    real_origins, real_held = pkgdb.origins, evidence._held_by_root
    try:
        # A file anyone but root can write: the package manager may have checked
        # another file than the one hashed, so it's only "couldn't be compared".
        pkgdb.origins = lambda paths: {p: (pkgdb.FROM_PACKAGE, "example-pkg") for p in paths}
        res, _ = quiet(triage.triage, s, str(flagged))
        assert res.verdict == triage.INVESTIGATE and res.origin[0].verdict == pkgdb.OWNED, res
        # Swapped around the check: the package manager answered about other content.
        real_hash = evidence._hash_now
        evidence._held_by_root = lambda filepath: True
        evidence._hash_now = lambda filepath: "0" * 64
        res, _ = quiet(triage.triage, s, str(flagged))
        assert res.verdict == triage.INVESTIGATE and not res.origin, res
        # ...and that's said, not left out: the answer was about other content.
        assert getattr(res, "origin_unchecked", []) == [
            "the package manager answered about other content (the file changed during the check)"], \
            f"a package answer about other content was dropped without a word: {getattr(res, 'origin_unchecked', [])}"
        evidence._hash_now = real_hash
        res, _ = quiet(triage.triage, s, str(flagged))
        assert res.verdict == triage.LIKELY_FALSE_POSITIVE, res
        assert res.origin[0].source == "package" and res.origin[0].subject == "example-pkg"
        pkgdb.origins = lambda paths: {p: (pkgdb.MODIFIED, "example-pkg") for p in paths}
        res, _ = quiet(triage.triage, s, str(flagged))
        assert res.verdict == triage.INVESTIGATE and "differs" in res.reasons[0], res.reasons
        # The package manager can't be asked (a timeout, say): said, not left out as if it had
        # nothing to say; and never "likely false positive".
        def no_answer(paths):
            raise TimeoutError("timed out")
        pkgdb.origins = no_answer
        res, out = quiet(triage.triage, s, str(flagged))
        assert getattr(res, "origin_unchecked", []) == ["the package manager couldn't be asked (TimeoutError)"], \
            f"a package check that failed was left out in silence: {getattr(res, 'origin_unchecked', [])}"
        assert res.verdict == triage.INVESTIGATE and not res.origin, res
        flat = " ".join(quiet(triage.show, res)[1].split())
        assert "Not checked: the package manager couldn't be asked (TimeoutError)" in flat, flat
        assert res.to_dict()["origin_unchecked"] == res.origin_unchecked, "in the JSON too"
        # Steam's records likewise.
        from ensign_scan import steam as steam_mod
        real_check = steam_mod.check
        steam_mod.check = lambda *a, **k: (_ for _ in ()).throw(ValueError("bad manifest"))
        try:
            pkgdb.origins = lambda paths: {p: (pkgdb.MODIFIED, "example-pkg") for p in paths}
            res, _ = quiet(triage.triage, s, str(flagged))
        finally:
            steam_mod.check = real_check
        assert res.origin_unchecked == ["Steam's records couldn't be checked (ValueError)"], res.origin_unchecked
        print("origin that couldn't be asked test passed ✓")
        # A known malware family's name outranks any origin.
        pkgdb.origins = lambda paths: {p: (pkgdb.FROM_PACKAGE, "example-pkg") for p in paths}
        clamd.name = "Win.Trojan.Vidar-1-0"
        set_record(s.engine, flagged, threat_name=clamd.name)
        res, _ = quiet(triage.triage, s, str(flagged))
        assert res.verdict == triage.TREAT_AS_REAL and res.detection.known_family == "Vidar", res
        assert any("official game builds and packages" in r for r in res.reasons), res.reasons
        clamd.name = "Test.Evil"
        set_record(s.engine, flagged, threat_name="Test.Evil")
    finally:
        pkgdb.origins, evidence._held_by_root = real_origins, real_held
    print("origin test passed ✓")

    # --- allowed by you: still triaged, and said ---------------------------------------------
    set_record(s.engine, flagged, scan_status=ScanStatus.ALLOWED.value)
    res, said = quiet(triage.triage, s, str(flagged))
    assert res.detection.allowed and any("marked it a false positive" in r for r in res.reasons)
    quiet(triage.show, res)
    _, said = quiet(triage.show, res)
    assert "you allowed it" in said, said
    set_record(s.engine, flagged, scan_status=ScanStatus.INFECTED.value)
    print("allowed file test passed ✓")

    # --- not fully scanned, and swept --------------------------------------------------------
    set_record(s.engine, clean, scan_status=ScanStatus.INCOMPLETE.value,
               threat_name="Heuristics.Limits.Exceeded.MaxFileSize")
    res, _ = quiet(triage.triage, s, str(clean), recheck=False)
    assert res.coverage.level == triage.NOT_FULLY_SCANNED and res.verdict == triage.INCOMPLETE, res
    # clamscan couldn't be run at all (not installed, say): the reason given is that, not a limit
    set_record(s.engine, clean, scan_status=ScanStatus.INCOMPLETE.value, threat_name=None,
               scan_result="not scanned: clamscan isn't installed")
    res, _ = quiet(triage.triage, s, str(clean), recheck=False)
    assert res.coverage.level == triage.NOT_FULLY_SCANNED and res.verdict == triage.INCOMPLETE, res
    assert "clamscan isn't installed" in res.coverage.detail and "limits" not in res.coverage.detail, \
        f"the reason ClamAV didn't scan it is lost: {res.coverage.detail!r}"
    set_record(s.engine, clean, scan_result="swept: nothing found in the raw bytes (3 slices); not a full scan")
    res, _ = quiet(triage.triage, s, str(clean))
    assert res.coverage.level == triage.SWEPT and res.verdict == triage.INCOMPLETE
    assert not res.recheck.ran and "too large" in res.recheck.how, "a swept file isn't rescanned: ClamAV can't"
    assert any("can't be called clean" in r for r in res.reasons), res.reasons
    print("partial coverage test passed ✓")

    # --- changed since the scan: no verdict -----------------------------------------------------
    flagged.write_bytes(b"MZ example plugin, EVIL-looking bytes, edited")
    res, _ = quiet(triage.triage, s, str(flagged))
    assert res.changed and res.verdict == triage.UNKNOWN and not res.recheck.ran, res
    assert res.personal_unchecked == "it changed since it was scanned", res.personal_unchecked
    flagged.write_bytes(b"MZ example plugin, EVIL-looking bytes")
    print("changed file test passed ✓")

    # --- sweep regressions: a deleted file, an unreadable one, a large one ---------------------
    gone = tree / "gone.dll"
    gone.write_bytes(b"MZ EVIL, soon deleted")
    quiet(s.scan_tree, tree)
    gone.unlink()
    res, _ = quiet(triage.triage, s, str(gone))
    assert not res.exists and res.verdict == triage.UNKNOWN and "no longer exists" in res.reasons[0], res
    assert res.origin == [] and res.signature is None and res.personal is None, "nothing about a gone file"
    assert res.personal_unchecked is None, "gone: there's no file to say it about"
    if os.geteuid() != 0:   # root reads anything
        flagged.chmod(0)
        try:
            res, _ = quiet(triage.triage, s, str(flagged))
        finally:
            flagged.chmod(0o644)
        assert res.exists and not res.read_now and "couldn't be read just now" in res.reasons[0], res
        assert res.personal_unchecked == "it couldn't be opened", res.personal_unchecked
        assert res.detection.signature == "Test.Evil", "the record still answers"
    res, _ = quiet(triage.triage, s, str(flagged))
    assert res.personal.whole and res.personal.checked == flagged.stat().st_size, \
        "triage checks the whole file"
    # The database folder is asked for once, however many files are triaged.
    asked = []
    s2 = Scanner(config, clamd=FakeClamd())
    real_read = s2._read_limits
    s2._read_limits = lambda: asked.append(1) or real_read()
    quiet(triage.run, s2, [str(flagged), str(flagged)], True)
    assert len(asked) <= 1, f"clamd's limits read {len(asked)} times"
    print("sweep regressions test passed ✓")

    # --- no clamd: from the record --------------------------------------------------------------
    res, _ = quiet(triage.triage, s, str(flagged), recheck=False)
    assert not res.recheck.ran and res.verdict == triage.INVESTIGATE, res
    print("no recheck test passed ✓")

    # --- JSON: the same facts, one list ---------------------------------------------------------
    out = io.StringIO()
    missing, _ = quiet(triage.run, s, [str(flagged), str(tree / "never.bin")], True, out)
    data = json.loads(out.getvalue())
    assert missing == 1 and len(data) == 2
    first = data[0]
    assert first["schema"] == triage.SCHEMA and first["path"] == str(flagged)
    assert first["assessment"]["verdict"] == triage.INVESTIGATE and first["assessment"]["reasons"]
    assert first["coverage"]["level"] == triage.SCANNED and first["detection"]["signature"] == "Test.Evil"
    assert data[1]["error"].startswith("no record"), data[1]
    print("JSON test passed ✓")

    # --- the command: --json keeps stdout to JSON alone ----------------------------------------
    cfg = Path(d, "config.toml")
    cfg.write_text(f'data_dir = "{d}/data"\nclamd_socket = "{d}/no-clamd.sock"\n')
    env = {**os.environ, "ENSIGN_CONFIG": str(cfg)}
    run = subprocess.run([_sys_path.executable, str(ROOT / "main.py"), "triage", str(flagged), "--json"],
                         capture_output=True, text=True, env=env, timeout=120)
    assert run.returncode == 0, (run.returncode, run.stderr[-2000:])
    data = json.loads(run.stdout)   # nothing but JSON
    assert data[0]["detection"]["signature"] == "Test.Evil" and not data[0]["recheck"]["ran"], data
    assert "isn't answering" in run.stderr, "without clamd, it says the answer is from the record"
    assert "I, Ensign, will be looking into your file shortly" in run.stderr, "the greeting says what it's doing"
    run = subprocess.run([_sys_path.executable, str(ROOT / "main.py"), "--json"],
                         capture_output=True, text=True, env=env, timeout=120)
    assert run.returncode == 2 and "--triage" in run.stdout + run.stderr, (run.stdout, run.stderr)
    print("command test passed ✓")

# --- the check just now didn't scan all of it: that decides the coverage --------------------
from ensign_scan.clamd import CUT_SHORT_MARK  # noqa: E402


def assessed(status: str, detail: str | None, detection=None, debug=True) -> triage.Result:
    res = triage.Result("/x", 1, "ab", False, "clean", None,
                        triage.Coverage(triage.SCANNED, "ClamAV scanned the whole file."), detection,
                        triage.Recheck(True, status, None, "clamscan, whole file", detail, debug))
    triage._assess(res)
    return res


cut = f"clamscan: OK, but {CUT_SHORT_MARK} (an archive member past a limit; from its debug log)"
res = assessed("incomplete", cut)
assert res.coverage.level == triage.NOT_FULLY_SCANNED and "Checked just now" in res.coverage.detail, res
assert res.verdict == triage.INCOMPLETE, "never 'scanned whole, nothing found' when it wasn't"
res = assessed("clean", None)
assert res.verdict == triage.NOTHING_FOUND and not any("--clamscan-debug" in r for r in res.reasons)
res = assessed("clean", None, debug=False)
assert any("--clamscan-debug" in r for r in res.reasons), "says how to check for silent skips"
flagged = triage.Detection("Test.Evil", "clamav", False)
res = assessed("infected", f"clamscan: Test.Evil FOUND (and {CUT_SHORT_MARK}: a limit)", flagged)
assert any("didn't scan all of it either" in r for r in res.reasons), res.reasons
print("cut short just now test passed ✓")

print("\nAll triage tests passed ✓")

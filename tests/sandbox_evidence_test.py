"""When the sandbox stops ClamAV on a file, Ensign keeps that as evidence
(evidence.SOURCE_SANDBOX), and triage and the lists use it.

  * a stop on one file is recorded, tied to that content; a stop before
    clamscan scanned anything (the machine, not a file) isn't;
  * it outlasts the error: a later scan that answers doesn't erase it;
  * triage: a stop makes an unscanned file "needs investigation", first
    reason; a stop again in triage's own check says so; a scan since
    without a stop points to an update instead; other content isn't
    covered by it;
  * the infected list shows it under a flagged file;
  * the triage report carries it.

The fake clamd stands in for clamscan and the sandbox: it answers with the
very message the sandbox's stop produces.

    python3 tests/sandbox_evidence_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import clamd as clamd_mod, evidence, reports, triage, triagereport  # noqa: E402
from ensign_scan.clamd import ScanOutcome, ScanStatus  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import Evidence, FileRecord  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()

STOP = f"stopped while scanning this file ({clamd_mod._KILLED_WHY})"
WHOLE_RUN = ("not run: the sandbox it runs in stopped it before it scanned anything, twice. "
             + clamd_mod._NEW_CALL_WHY)


class FakeClamd:
    """BITE: the sandbox stops ClamAV (until `fixed`, as after an update).
    EVIL: flagged. RUN: a stop of the whole run, before any file."""
    def __init__(self):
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
        if b"BITE" in data and not self.fixed:
            return ScanOutcome(ScanStatus.ERROR, f"clamscan: {STOP}")
        if b"RUN" in data:
            return ScanOutcome(ScanStatus.ERROR, f"clamscan: {WHOLE_RUN}")
        if b"EVIL" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = fn(*args, **kwargs)
    return result, " ".join(out.getvalue().split())


def stops(engine) -> dict[str, str]:
    with Session(engine) as session:
        return {fp: e.content_hash for fp, e in session.query(FileRecord.filepath, Evidence).join(
            Evidence, Evidence.file_id == FileRecord.id).filter(Evidence.source == evidence.SOURCE_SANDBOX)}


assert clamd_mod.stopped_by_sandbox(f"clamscan: {STOP}")
assert clamd_mod.stopped_by_sandbox(f"clamscan: {STOP}; the rest of its batch was scanned again without it")
assert not clamd_mod.stopped_by_sandbox(f"clamscan: {WHOLE_RUN}"), "the machine, not a file"
assert not clamd_mod.stopped_by_sandbox(None) and not clamd_mod.stopped_by_sandbox("")
print("stop recognised test passed ✓")

with tempfile.TemporaryDirectory() as d:
    tree = Path(d, "tree")
    tree.mkdir()
    bite, run, evil = tree / "bite.bin", tree / "run.bin", tree / "evil.bin"
    bite.write_bytes(b"crafted BITE bytes")
    run.write_bytes(b"RUN")
    evil.write_bytes(b"EVIL")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    max_workers=2)
    clamd = FakeClamd()
    s = Scanner(config, clamd=clamd)
    quiet(s.scan_tree, tree)

    # --- recorded for the file it happened on, and only that -------------------------------
    import hashlib
    recorded = stops(s.engine)
    assert set(recorded) == {str(bite)}, recorded
    assert recorded[str(bite)] == hashlib.sha256(bite.read_bytes()).hexdigest()
    print("recorded test passed ✓")

    # --- triage: needs investigation, and it happened again just now -------------------------
    res, _ = quiet(triage.triage, s, str(bite))
    assert res.sandbox_stopped and res.sandbox_stopped_now, res
    assert res.verdict == triage.INVESTIGATE, res.verdict
    assert res.reasons[0].startswith("The sandbox stopped ClamAV again just now"), res.reasons
    res, _ = quiet(triage.triage, s, str(bite), recheck=False)
    assert not res.sandbox_stopped_now and res.verdict == triage.INVESTIGATE
    assert res.reasons[0].startswith("The sandbox stopped ClamAV while it scanned this exact content")
    print("triage needs investigation test passed ✓")

    # --- an update fixed it: a later scan answers, the stop stays, and points to the update ---
    clamd.fixed = True
    with Session(s.engine) as session:   # rescan it
        session.query(FileRecord).filter(FileRecord.filepath == str(bite)).update(
            {FileRecord.file_size: -1})
        session.commit()
    quiet(s.scan_tree, tree)
    assert str(bite) in stops(s.engine), "a later scan that answers doesn't erase it"
    res, _ = quiet(triage.triage, s, str(bite), recheck=False)
    assert res.stored_status == "clean" and res.sandbox_scanned_since, res
    assert res.verdict == triage.NOTHING_FOUND, res.verdict
    assert any("points to an update" in r for r in res.reasons), res.reasons
    res, _ = quiet(triage.triage, s, str(bite))
    assert res.verdict == triage.NOTHING_FOUND and any("just now" in r for r in res.reasons), res.reasons
    print("update test passed ✓")

    # --- the triage report carries it ----------------------------------------------------------
    data = triagereport.build(res, "test")
    assert data["sandbox"]["stopped_clamav_on"] and data["sandbox"]["scanned_since_without_a_stop"]
    print("triage report test passed ✓")

    # --- other content: not covered --------------------------------------------------------
    bite.write_bytes(b"other content now")
    res, _ = quiet(triage.triage, s, str(bite), recheck=False)
    assert res.sandbox_stopped is None and not any("sandbox" in r for r in res.reasons), res
    print("other content test passed ✓")

    # --- the infected list shows it under a flagged file ----------------------------------------
    clamd.fixed = False
    evil.write_bytes(b"EVIL and BITE")   # flagged first, then a check that's stopped
    clamd_real = clamd.scan_fd
    clamd.scan_fd = lambda fd, label="": ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND",
                                                     "Test.Evil")
    quiet(s.scan_tree, tree)
    clamd.scan_fd = clamd_real
    with Session(s.engine) as session:
        session.query(FileRecord).filter(FileRecord.filepath == str(evil)).update(
            {FileRecord.file_size: -1})
        session.commit()
    quiet(s.scan_tree, tree)
    with Session(s.engine) as session:
        rec = session.query(FileRecord).filter(FileRecord.filepath == str(evil)).one()
        assert rec.scan_status == "infected" and rec.last_error, "an error keeps the verdict"
    assert str(evil) in stops(s.engine)
    _, listed = quiet(reports.list_infected, s.engine)
    assert "Sandbox:" in listed and "stopped ClamAV while it scanned this exact content" in listed, listed
    print("infected list test passed ✓")

print("\nAll sandbox evidence tests passed ✓")

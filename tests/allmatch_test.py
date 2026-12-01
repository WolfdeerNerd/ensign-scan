"""Every signature in a flagged file, not only the first.

ClamAV stops at the first signature that matches. So a false positive you
allowed could hide a second, different detection in the same content.
Ensign asks for every match: a file clamd flags goes on to
clamscan --allmatch, and the answers are merged. Checked here:

  * clamd's hit is kept, and clamscan's other signatures are added to it;
    clamscan never clears clamd's hit;
  * each signature is a finding of its own;
  * a file counts as allowed only when every signature in it is allowed:
    `allow` lists them all and allows them together, a folder allow
    allows one, and the file stays infected, named by one that isn't;
  * unallow, reconcile and "new in folders you allowed" follow;
  * the sweep's result text says where each signature was found.

Runs anywhere: clamd and clamscan are stand-ins.

    python3 tests/allmatch_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import allowlist  # noqa: E402
from ensign_scan import scanner as scanner_mod  # noqa: E402
from ensign_scan.clamd import ScanOutcome, _clamscan_verdict  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.findings import signatures  # noqa: E402
from ensign_scan.models import Allowance, FileRecord, Finding, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner, sweep_hit_places  # noqa: E402


def quiet(fn, *args, **kw):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = fn(*args, **kw)
    return result, out.getvalue()


# --- clamscan's lines: one per signature ----------------------------------------------------------
out = _clamscan_verdict(["Sig.A FOUND", "Sig.B FOUND", "Sig.A FOUND"], "")
assert out.status == ScanStatus.INFECTED and out.threat_name == "Sig.A", out
assert out.also == (("Sig.B", "clamav"),), "each signature once"
assert out.signatures == [("Sig.A", "clamav"), ("Sig.B", "clamav")]
limits = _clamscan_verdict(["Heuristics.Limits.Exceeded.MaxFileSize FOUND", "Sig.A FOUND"], "")
assert limits.threat_name == "Sig.A" and limits.also == (), "a limits note isn't a signature"
print("clamscan --allmatch lines test passed ✓")


# --- the sweep's result text, read back ----------------------------------------------------------
places = sweep_hit_places(
    "sweep: A-1 FOUND in bytes 0-10 of 99. ClamAV can't scan this file whole. Also found: "
    "B-2 (the file's MD5 matches this ClamAV hash signature); C-3 at byte 5 of 99 by YARA, "
    "using Ensign's translation of this ClamAV signature. YARA matched 2 more signature(s), "
    "not named here.")
assert places == {"A-1": "in bytes 0-10 of 99",
                  "B-2": "(the file's MD5 matches this ClamAV hash signature)",
                  "C-3": "at byte 5 of 99 by YARA, using Ensign's translation of this ClamAV signature"}, places
old = sweep_hit_places("sweep: X FOUND in bytes 5-9 of 50. ClamAV can't scan this file whole; the "
                       "sweep found this signature in it.")
assert old == {"X": "in bytes 5-9 of 50"}, f"the wording before 0.13.0 still reads: {old}"
assert sweep_hit_places("clamscan: x FOUND") == {}
print("sweep result text test passed ✓")


class FakeClamd:
    """Flags content containing TWO (or ONE) as Sig.A: the first match only, as clamd does."""
    def __init__(self):
        self.version = 27000

    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def supports_fildes(self):
        return True

    def signature_version(self):
        return self.version

    def max_threads(self):
        return 4

    def limits(self):
        from ensign_scan.clamd import DEFAULT_LIMITS
        return DEFAULT_LIMITS

    def memory_in_use(self):
        return 2**20

    def scan_fd(self, fd, label=""):
        import os
        data = os.pread(fd, 1 << 20, 0)
        if b"TWO" in data or b"ONE" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Sig.A FOUND", "Sig.A")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


clamscan_says: dict[str, ScanOutcome] = {}   # content marker -> what the stand-in clamscan says


def fake_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None):
    import os
    got = {}
    for fd in fds:
        data = os.pread(fd, 1 << 20, 0)
        if b"TWO" in data:
            got[fd] = clamscan_says.get("TWO", ScanOutcome(
                ScanStatus.INFECTED, "clamscan: Sig.A FOUND / Sig.B FOUND", "Sig.A",
                also=(("Sig.B", "clamav"),)))
        elif b"ONE" in data:
            got[fd] = ScanOutcome(ScanStatus.INFECTED, "clamscan: Sig.A FOUND", "Sig.A")
        else:
            got[fd] = ScanOutcome(ScanStatus.CLEAN, "clamscan: OK")
        if on_result is not None:
            on_result(fd, got[fd])
    return got


real = (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available, scanner_mod.clamscan_user)
scanner_mod.scan_fds_with_clamscan = fake_clamscan
scanner_mod.clamscan_cli_available = lambda: True
scanner_mod.clamscan_user = lambda: None
try:
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d, "tree")
        (tree / "data").mkdir(parents=True)
        two = tree / "data" / "two.dat"
        two.write_bytes(b"has TWO signatures")
        copy = tree / "copy-of-two.dat"
        copy.write_bytes(b"has TWO signatures")
        one = tree / "data" / "one.dat"
        one.write_bytes(b"has ONE signature")
        Path(d, "data").mkdir()
        config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                        max_workers=2)
        clamd = FakeClamd()

        def scan():
            s = Scanner(config, clamd=clamd)
            quiet(s.scan_tree, tree)
            return s

        def record(path):
            with Session(engine) as session:
                r = session.query(FileRecord).filter(FileRecord.filepath == str(path)).one()
                return r.scan_status, r.threat_name, signatures(session, [r])[r.id]

        def states(path):
            with Session(engine) as session:
                r = session.query(FileRecord).filter(FileRecord.filepath == str(path)).one()
                return {f.signature: f.state for f in session.query(Finding).filter(
                    Finding.file_id == r.id, Finding.state != "gone")}

        # --- clamd's hit, plus every other signature from clamscan ------------------------------
        s = scan()
        engine = s.engine
        assert record(two) == ("infected", "Sig.A", [("Sig.A", "clamav"), ("Sig.B", "clamav")]), record(two)
        assert states(two) == {"Sig.A": "open", "Sig.B": "open"}, states(two)
        assert record(one) == ("infected", "Sig.A", [("Sig.A", "clamav")]), record(one)
        with Session(engine) as session:
            raw = session.query(FileRecord.scan_result).filter(FileRecord.filepath == str(two)).scalar()
        assert "clamscan --allmatch also: Sig.B" in raw, raw
        print("every signature recorded test passed ✓")

        # --- shown: the infected list and triage name every signature --------------------------
        from ensign_scan import reports, triage
        _, said = quiet(reports.list_infected, engine)
        assert "Also flagged by: Sig.B" in said, said
        # A known malware family in the second signature makes it "treat as real".
        clamscan_says["TWO"] = ScanOutcome(ScanStatus.INFECTED, "clamscan: Sig.A / Vidar", "Sig.A",
                                           also=(("Win.Trojan.Vidar-1-0", "clamav"),))
        clamd.version += 1
        s = Scanner(config, clamd=clamd)
        quiet(s.rescan_infected)
        quiet(s.scan_oversized)
        res, said = quiet(triage.triage, s, str(two), recheck=False)
        assert [o.signature for o in res.detection.also] == ["Win.Trojan.Vidar-1-0"], res.detection.also
        assert res.verdict == triage.TREAT_AS_REAL, (res.verdict, res.reasons)
        assert "in another signature found in the same file" in res.reasons[0], res.reasons
        _, said = quiet(triage.show, res)
        assert "Also:" in said and "Vidar" in said, said
        clamscan_says.clear()
        clamd.version += 1
        s = Scanner(config, clamd=clamd)
        quiet(s.rescan_infected)
        quiet(s.scan_oversized)
        assert record(two)[2] == [("Sig.A", "clamav"), ("Sig.B", "clamav")], record(two)
        from ensign_scan import fpreport
        out, said = quiet(fpreport.make_report, s, config, str(two))
        assert out is not None and "also flagged by Sig.B" in said and "once for each" in said, said
        print("every signature shown test passed ✓")

        # clamscan never clears clamd's hit (say the signatures updated in between).
        clamscan_says["TWO"] = ScanOutcome(ScanStatus.CLEAN, "clamscan: OK")
        clamd.version += 1
        s = Scanner(config, clamd=clamd)
        quiet(s.rescan_infected)
        quiet(s.scan_oversized)
        assert record(two)[:2] == ("infected", "Sig.A"), record(two)
        clamscan_says.clear()
        quiet(s.rescan_infected)
        quiet(s.scan_oversized)
        assert len(record(two)[2]) == 2, record(two)
        print("clamd's hit kept test passed ✓")

        # --- allow: every signature, together ------------------------------------------------
        ok, said = quiet(allowlist.allow, engine, str(two), lambda prompt: True)
        assert ok and "Signatures: 2" in said and "Sig.A" in said and "Sig.B" in said, said
        assert record(two)[0] == "allowed" and record(copy)[0] == "allowed", (record(two), record(copy))
        assert states(two) == {"Sig.A": "allowed", "Sig.B": "allowed"}, states(two)
        ok, said = quiet(allowlist.unallow, engine, str(two))
        assert ok and record(two)[0] == "infected" and record(copy)[0] == "infected"
        with Session(engine) as session:
            assert session.query(Allowance).count() == 0, "both allowances undone"
        print("allow every signature test passed ✓")

        # --- a folder allow is one signature: the other keeps the file infected --------------
        n, said = quiet(allowlist.allow_folder, engine, str(tree / "data"), "Sig.A", lambda prompt: True)
        assert n == 2, said
        assert record(one)[0] == "allowed", record(one)
        assert record(two)[:2] == ("infected", "Sig.B"), \
            f"still infected, named by the one that isn't allowed: {record(two)}"
        assert "1 of them stay infected" in said and "another signature" in said, said
        assert states(two) == {"Sig.A": "allowed", "Sig.B": "open"}, states(two)
        assert record(copy)[:2] == ("infected", "Sig.B"), "the copy elsewhere too"
        # Sig.A is allowed for two.dat: it isn't "new in the folder" for Sig.A.
        listed, said = quiet(allowlist.new_in_allowed_folders, engine)
        assert listed == 0, said
        # A rescan keeps it that way: allowed only when every signature is.
        clamd.version += 1
        s = Scanner(config, clamd=clamd)
        quiet(s.rescan_infected)
        quiet(s.scan_oversized)
        assert record(two)[:2] == ("infected", "Sig.B"), record(two)
        # Allowing the file itself now allows what's left.
        ok, said = quiet(allowlist.allow, engine, str(two), lambda prompt: True)
        assert ok and "Signature: Sig.B" in said, said
        assert record(two)[0] == "allowed", record(two)
        print("folder allow is one signature test passed ✓")

        # --- reconcile: "allowed" with a signature that isn't is infected again ---------------
        with Session(engine) as session:
            session.query(Allowance).filter(Allowance.threat_name == "Sig.B").delete()
            session.commit()
        assert allowlist.orphaned(engine), "allowed, but Sig.B isn't"
        assert allowlist.reconcile(engine) >= 1
        assert record(two)[:2] == ("infected", "Sig.B"), record(two)
        print("reconcile test passed ✓")

        # --- unallow-folder: Sig.A again, for everything under the folder ---------------------
        ok, said = quiet(allowlist.unallow_folder, engine, str(tree / "data"), "Sig.A")
        assert ok and record(one)[0] == "infected", (said, record(one))
        assert states(two) == {"Sig.A": "open", "Sig.B": "open"}, states(two)
        print("unallow folder test passed ✓")
finally:
    scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_cli_available, scanner_mod.clamscan_user = real

print("\nAll all-match tests passed ✓")

"""The sweep: files too large for ClamAV, read in overlapping slices.

ClamAV can't scan a file over about 2 GiB. With sweep_huge_files (or
--sweep), Ensign reads such files in slices, each passed to clamscan through
an in-memory file, and flags the whole file if a slice matches a signature.
Checked here:

  * slices overlap, so a signature cut by a slice boundary is still found,
    and no slice is larger than the slice size;
  * a hit flags the file infected; a heuristic hit is only noted; nothing
    found leaves it "not fully scanned", never clean;
  * the normal rescan passes don't undo a sweep verdict; signature updates
    re-sweep it (a fixed false positive goes back to "not fully scanned");
  * an allowed sweep hit stays allowed; no in-memory files are left open.

Runs anywhere with a stand-in for clamscan (64 KiB slices) that flags
"EVIL" and, as a heuristic, "HEUR". With ENSIGN_TEST_CLAMD_SOCKET set (CI),
the end sweeps a real 2049 MiB sparse file through real clamscan.

    python3 tests/sweep_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import errno  # noqa: E402
import dataclasses  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
from datetime import timedelta  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import allowlist, scanner as scanner_mod  # noqa: E402
from ensign_scan.clamd import ClamdLimits, ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus, utcnow  # noqa: E402
from ensign_scan.scanner import Scanner, _sweep_slices  # noqa: E402

import fakescan  # noqa: E402

LIMIT = 64 * 1024
SLICE = LIMIT - 1   # the slice size here: 65535 bytes, stepping 49152
TOO_BIG = "Heuristics.Limits.Exceeded.MaxFileSize"


# --- slices: cover the file, overlap, never exceed the slice size ------------------------------
for size, length, overlap in ((1_000_000, 65_535, 16_383), (65_535, 65_535, 16_383), (10, 4, 1)):
    spans = _sweep_slices(size, length, overlap)
    assert spans[0][0] == 0 and spans[-1][1] == size, spans
    assert all(e - s <= length for s, e in spans)
    assert all(b[0] == a[1] - overlap for a, b in zip(spans, spans[1:], strict=False)), "each overlaps the next"
assert _sweep_slices(0, 10, 2) == []
print("slice layout test passed ✓")

# --- the YARA pass can't read the file's start: said, not raised ---------------------------------
with tempfile.TemporaryDirectory() as d:
    dir_fd = os.open(d, os.O_RDONLY)   # reading a folder's descriptor fails (EISDIR), as a bad disk would
    try:
        fake_self = types.SimpleNamespace(big_rules=types.SimpleNamespace(count=1), _yara_worker=object())
        try:
            hits, note = Scanner._yara_one(fake_self, dir_fd, Path("big.img"), 0)
        except OSError as exc:
            raise AssertionError(f"a read error in the YARA pass escaped: {exc}") from None
    finally:
        os.close(dir_fd)
assert hits == [] and note and note.startswith("YARA pass couldn't read the file's start ("), note
print("YARA pass read error test passed ✓")

# --- the weak signatures: a YARA pass of their own, after the main one ---------------------------
# Signatures with under 4 known bytes in a row (bigrules.MIN_FIXED_RUN) are built into their own
# rule sets (any_weak, pe_weak, elf_weak) and searched in a second child. Either pass failing is
# said, and never takes away what the other found.
class TwoPassWorker:
    """Answers scan() per rule set: a list of hits, or a ChildFailed to raise."""
    def __init__(self, answers, undecided=None):
        self.answers, self.calls = answers, []
        self.undecided_for = undecided or {}
        self.more, self.undecided, self.undecided_more = 0, [], 0

    def scan(self, fd, buckets, label=""):
        self.calls.append(list(buckets))
        self.more, self.undecided, self.undecided_more = 0, [], 0
        answer = self.answers[tuple(buckets)]
        if isinstance(answer, Exception):
            raise answer
        self.undecided = list(self.undecided_for.get(tuple(buckets), []))
        return list(answer)


def two_passes(answers, counts, undecided=None):
    worker = TwoPassWorker(answers, undecided)
    rules = types.SimpleNamespace(count=sum(counts.values()), counts=counts)
    fake = types.SimpleNamespace(big_rules=rules, _yara_worker=worker)
    with tempfile.TemporaryFile() as f:
        f.write(b"\0" * 4096)
        f.flush()
        with contextlib.redirect_stdout(io.StringIO()) as said:
            hits, note = Scanner._yara_one(fake, f.fileno(), Path("big.img"), 4096)
    return worker, hits, note, " ".join(said.getvalue().split())


from ensign_scan import yarachild  # noqa: E402

COUNTS = {"any": 5, "pe": 0, "elf": 0, "any_weak": 2, "pe_weak": 0, "elf_weak": 0}
worker, hits, note, out = two_passes({("any",): [("Test.Strong", 10)], ("any_weak",): [("Test.Weak", 5)]},
                                     COUNTS)
assert worker.calls == [["any"], ["any_weak"]], f"the weak signatures weren't searched in a pass of their own: {worker.calls}"
assert hits == [("Test.Weak", 5), ("Test.Strong", 10)] and note is None, (hits, note)
assert "2 signatures with few known bytes" in out, out

# The weak pass fails: the main pass's hit stands, and the file says why the weak ones weren't checked.
worker, hits, note, _ = two_passes({("any",): [("Test.Strong", 10)],
                                    ("any_weak",): yarachild.ChildFailed("it needed more than its memory allowance")},
                                   COUNTS)
assert hits == [("Test.Strong", 10)], f"a failed weak pass took away the main pass's hit: {hits}"
assert note and "2 signatures with few known bytes" in note and "memory allowance" in note, \
    f"a weak pass that didn't finish left no trace: {note}"

# The main pass fails: the weak pass still runs, and both are said.
worker, hits, note, _ = two_passes({("any",): yarachild.ChildFailed("the YARA process was stopped by SIGBUS"),
                                    ("any_weak",): [("Test.Weak", 5)]}, COUNTS)
assert worker.calls == [["any"], ["any_weak"]] and hits == [("Test.Weak", 5)], (worker.calls, hits)
assert note and note.startswith("YARA pass didn't finish: the YARA process was stopped by SIGBUS"), note

# Signatures either pass couldn't decide (the match cap) are said together.
worker, hits, note, _ = two_passes({("any",): [], ("any_weak",): []}, COUNTS,
                                   undecided={("any",): ["Test.CrowdedA"], ("any_weak",): ["Test.CrowdedB"]})
assert sorted(worker.undecided) == ["Test.CrowdedA", "Test.CrowdedB"], \
    f"a signature one pass couldn't decide was dropped: {worker.undecided}"

# No weak rules for this kind of file: one pass only.
worker, hits, note, _ = two_passes({("any",): []}, {**COUNTS, "any_weak": 0})
assert worker.calls == [["any"]] and note is None, worker.calls
print("weak signatures' own YARA pass test passed ✓")


class FakeClamd:
    """Answers for clamscan: every file here is over ClamAV's ceiling; in a
    slice, flags EVIL (unless `fixed`, i.e. newer signatures dropped that
    one) and, as a heuristic, HEUR. Records each slice."""
    def __init__(self):
        self.version = 27000
        self.fixed = False
        self.broken = False   # slices come back as errors (clamd stopped answering)
        self.slices: list[int] = []

    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def supports_fildes(self):
        return True

    def signature_version(self):
        return self.version

    def max_threads(self):
        return 6

    def limits(self):
        return ClamdLimits(LIMIT, 0, None, False, "test", pcre_max_file_size=0)

    def memory_in_use(self):
        return 2**20

    def scan_fd(self, fd, label=""):
        if not fakescan.is_slice(fd):
            return ScanOutcome(ScanStatus.INCOMPLETE, f"clamscan: {TOO_BIG} FOUND", TOO_BIG)
        data = os.pread(fd, 1 << 22, 0)
        self.slices.append(len(data))
        if self.broken:
            return ScanOutcome(ScanStatus.ERROR, f"{label}: clamscan couldn't be run")
        if b"EVIL" in data and not self.fixed:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        if b"WORM" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Worm FOUND", "Test.Worm")
        if b"HEUR" in data:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Heuristics.Test FOUND", "Heuristics.Test")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def statuses(engine) -> dict[str, tuple[str, str | None, str | None]]:
    with Session(engine) as session:
        return {Path(r.filepath).name: (r.scan_status, r.threat_name, r.scan_result)
                for r in session.query(FileRecord)}


def memfds_open() -> int:
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        with contextlib.suppress(OSError):
            n += os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:")
    return n


real = (scanner_mod.clamscan_user, scanner_mod._SWEEP_SLICE_MAX)
fakescan.route()
scanner_mod.clamscan_user = lambda: None
scanner_mod._SWEEP_SLICE_MAX = SLICE
try:
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d, "tree")
        tree.mkdir()
        size = 300 * 1024
        (tree / "deep.img").write_bytes(b"\0" * 200_000 + b"EVIL" + b"\0" * (size - 200_004))
        # slices are 65535 bytes, stepping 49152: put EVIL across the end of the first slice
        (tree / "straddle.img").write_bytes(b"\0" * 65_533 + b"EVIL" + b"\0" * (size - 65_537))
        (tree / "heur.img").write_bytes(b"\0" * 100_000 + b"HEUR" + b"\0" * (size - 100_004))
        (tree / "empty.img").write_bytes(b"\0" * size)
        Path(d, "data").mkdir()
        config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                        max_workers=3, rescan_after_signature_updates=1,
                        resweep_after_signature_updates=1, resweep_after_days=0)
        clamd = FakeClamd()

        def scanner():
            return Scanner(config, clamd=clamd)

        def scan(sweep: bool):
            s = scanner()
            with contextlib.redirect_stdout(io.StringIO()):
                s.scan_tree(tree)
                s.rescan_infected()
                s.rescan_stale(days=0)  # everything counts as stale: the hardest case
                if sweep:
                    s.sweep_huge([str(tree)])
            return s

        engine = scan(sweep=False).engine
        # A rescan_after_days longer than a date can hold means nothing is stale,
        # not an OverflowError at the end of the scan.
        with contextlib.redirect_stdout(io.StringIO()) as said:
            scanner().rescan_stale(days=1_000_000)
        assert "No stale files" in said.getvalue(), said.getvalue()
        assert all(v[0] == "incomplete" for v in statuses(engine).values()), statuses(engine)

        # --- the sweep -------------------------------------------------------------------------
        scan(sweep=True)
        st = statuses(engine)
        assert st["deep.img"][:2] == ("infected", "Test.Evil"), st["deep.img"]
        assert st["deep.img"][2].startswith("sweep: Test.Evil FOUND in bytes "), st["deep.img"]
        assert st["straddle.img"][:2] == ("infected", "Test.Evil"), \
            f"a signature cut by a slice boundary is found in the overlap: {st['straddle.img']}"
        assert st["heur.img"][0] == "incomplete" and "Heuristics.Test" in st["heur.img"][2] \
            and "not counted" in st["heur.img"][2], f"a heuristic hit is only noted: {st['heur.img']}"
        assert st["empty.img"][0] == "incomplete" and st["empty.img"][2].startswith("swept: "), \
            "nothing found is still not fully scanned, never clean"
        assert clamd.slices and max(clamd.slices) <= SLICE, "no slice is larger than the slice size"
        assert memfds_open() == 0, "every in-memory slice is closed"
        print("sweep verdicts test passed ✓")

        # --- every signature, in every slice: the first hit doesn't end the sweep -------------
        (tree / "two.img").write_bytes(b"\0" * 1000 + b"EVIL" + b"\0" * 200_000 + b"WORM"
                                       + b"\0" * (size - 201_008))
        clamd.slices.clear()
        scan(sweep=True)
        swept_two = [n for n in clamd.slices]   # every slice of two.img was read
        with Session(engine) as session:
            r = session.query(FileRecord).filter(FileRecord.filename == "two.img").one()
            from ensign_scan.findings import signatures
            found = signatures(session, [r])[r.id]
            raw = r.scan_result
        assert (r.scan_status, r.threat_name) == ("infected", "Test.Evil"), (r.scan_status, r.threat_name)
        assert found == [("Test.Evil", "clamav"), ("Test.Worm", "clamav")], found
        assert "Also found: Test.Worm in bytes " in raw, raw
        assert len(swept_two) >= 6, "the sweep went on after its first hit"
        (tree / "two.img").unlink()
        scan(sweep=False)   # forget it
        print("every signature in the sweep test passed ✓")

        # --- nothing found, in content that isn't the record's: no verdict --------------------
        def record(name):
            with Session(engine) as session:
                r = session.query(FileRecord).filter(FileRecord.filename == name).one()
                return r.file_hash, r.ctime_ns, r.last_error, r.scan_result

        real_hash = record("empty.img")[0]
        with Session(engine) as session:   # a record whose hash isn't the file's (tampered, say)
            session.query(FileRecord).filter(FileRecord.filename == "empty.img").update(
                {FileRecord.file_hash: "0" * 64})
            session.commit()
        clamd.version += 1                 # due for a re-sweep
        swept_before = record("empty.img")[3]
        s = scanner()
        with contextlib.redirect_stdout(io.StringIO()) as said:
            s.sweep_huge([str(tree)])
        _, ctime, err, result = record("empty.img")
        assert "changed while it was swept" in said.getvalue(), said.getvalue()
        assert err == "changed while it was swept" and ctime is None, (err, ctime)
        assert result == swept_before, "no new verdict recorded"
        scan(sweep=True)                   # scanned again, then swept: settles
        assert record("empty.img")[0] == real_hash and record("empty.img")[2] is None, record("empty.img")
        assert statuses(engine)["empty.img"][2].startswith("swept: "), statuses(engine)["empty.img"]

        class EditsMidSweep(FakeClamd):     # the file is edited in place while it's swept
            def scan_fd(self, fd, label=""):
                if "empty.img" in label and fakescan.is_slice(fd) and not getattr(self, "edited", False):
                    self.edited = True
                    with open(tree / "empty.img", "r+b") as fh:
                        fh.seek(10)
                        fh.write(b"x")
                return super().scan_fd(fd, label)
        clamd.version += 1
        editing = EditsMidSweep()
        editing.version = clamd.version
        with contextlib.redirect_stdout(io.StringIO()) as said:
            Scanner(config, clamd=editing).sweep_huge([str(tree)])
        assert "empty.img changed while it was swept" in said.getvalue(), said.getvalue()
        assert record("empty.img")[1] is None, "scanned again next run"
        (tree / "empty.img").write_bytes(b"\0" * size)
        scan(sweep=True)
        print("changed while swept test passed ✓")

        # --- one file's failure ends neither the sweep nor the run -------------------------------
        clamd.version += 1                 # every file is due for a re-sweep
        s = scanner()
        real_one = s._sweep_one

        def one_fails(path, *args):
            if path.name == "deep.img":
                raise OSError(errno.EIO, "Input/output error")
            return real_one(path, *args)

        s._sweep_one = one_fails
        with contextlib.redirect_stdout(io.StringIO()) as said:
            try:
                swept = s.sweep_huge([str(tree)])
            except OSError as exc:
                raise AssertionError(f"one file's error ended the whole sweep: {exc}") from None
        text = " ".join(said.getvalue().split())
        assert "deep.img: the sweep of this file failed (OSError: [Errno 5] Input/output error)" in text, text
        assert swept >= 3, f"the other files were swept: {swept}"
        assert statuses(engine)["deep.img"][0] == "infected", "its record is left as it was"
        scan(sweep=True)                   # settled again for the tests below
        print("one file's sweep failing test passed ✓")

        # --- once swept, not swept again; the rescans don't undo it ----------------------------
        clamd.slices.clear()
        scan(sweep=True)
        assert not clamd.slices, "unchanged and swept: not swept again"
        assert statuses(engine)["deep.img"][0] == "infected", \
            "the infected and stale rescans must not turn a sweep hit back into 'not fully scanned'"
        print("sweep verdicts kept test passed ✓")

        # --- allowing a sweep hit: stays allowed when re-swept --------------------------------
        with contextlib.redirect_stdout(io.StringIO()):
            assert allowlist.allow(engine, str(tree / "straddle.img"), lambda p: True)
        clamd.version += 1  # signatures moved on: sweep verdicts are re-swept
        scan(sweep=True)
        st = statuses(engine)
        assert st["straddle.img"][0] == "allowed", st["straddle.img"]
        assert st["deep.img"][0] == "infected"
        print("allowed sweep hit test passed ✓")

        # --- a re-sweep that couldn't finish never clears an earlier hit -----------------------
        clamd.version += 1
        clamd.broken = True
        scan(sweep=True)
        st = statuses(engine)
        assert st["deep.img"][:2] == ("infected", "Test.Evil"), f"failed slices cleared a hit: {st['deep.img']}"
        assert st["straddle.img"][0] == "allowed", st["straddle.img"]
        from ensign_scan.models import Finding
        with Session(engine) as session:
            states = {f.state for f in session.query(Finding).join(
                FileRecord, FileRecord.id == Finding.file_id).filter(FileRecord.filename == "deep.img")}
        assert states == {"open"}, states
        clamd.broken = False
        clamd.slices.clear()
        scan(sweep=True)
        assert clamd.slices, "left due, so the next run sweeps it again"
        assert statuses(engine)["deep.img"][0] == "infected"
        print("unfinished re-sweep keeps the hit test passed ✓")

        # --- a YARA pass hit: kept while the YARA pass can't say otherwise ---------------------
        from types import SimpleNamespace

        from ensign_scan.models import ENGINE_CLAMAV_YARA
        yara_answer = {"value": ([("Test.Yara", 4096)], None)}

        class NoWorker:
            more = 0
            undecided: list = []
            undecided_more = 0

            def __init__(self, *args):
                pass

            def close(self, kill=False):
                pass

        real_yara = (Scanner._load_big_rules, Scanner._yara_one, scanner_mod.yarachild.Worker)

        def with_yara(self):
            self.big_rules = SimpleNamespace(compiled=None, count=1, names={})

        def yara_one(self, fd, path, size):
            return yara_answer["value"] if path.name in ("yhit.img", "both.img") else ([], None)
        Scanner._load_big_rules, Scanner._yara_one = with_yara, yara_one
        scanner_mod.yarachild.Worker = NoWorker
        try:
            (tree / "yhit.img").write_bytes(b"\0" * size)
            scan(sweep=True)
            st = statuses(engine)
            assert st["yhit.img"][:2] == ("infected", "Test.Yara"), st["yhit.img"]
            with Session(engine) as session:
                assert session.query(FileRecord).filter(
                    FileRecord.filename == "yhit.img").one().threat_engine == ENGINE_CLAMAV_YARA

            # The YARA pass doesn't finish (it has no time limit, so it crashed):
            # the hit stands, and the next run tries again.
            clamd.version += 1
            yara_answer["value"] = ([], "YARA pass didn't finish: the YARA process was stopped")
            scan(sweep=True)
            assert statuses(engine)["yhit.img"][0] == "infected", statuses(engine)["yhit.img"]
            clamd.slices.clear()
            scan(sweep=True)
            assert clamd.slices, "a YARA pass that didn't finish is tried again the next run"

            # No YARA pass this run: the hit stands, and the next run tries again.
            clamd.version += 1
            Scanner._load_big_rules = lambda self: None
            scan(sweep=True)
            assert statuses(engine)["yhit.img"][0] == "infected"
            Scanner._load_big_rules = with_yara

            # The YARA pass finishes and finds nothing: now the hit is cleared.
            yara_answer["value"] = ([], None)
            scan(sweep=True)
            assert statuses(engine)["yhit.img"][0] == "incomplete", statuses(engine)["yhit.img"]

            # The YARA pass ran, but its match cap kept a signature from being decided: the
            # record and the screen say so, never just "nothing found".
            clamd.version += 1
            NoWorker.undecided = ["Test.Crowded"]
            try:
                swept = scanner()
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    swept.scan_tree(tree)
                    swept.rescan_infected()
                    swept.rescan_stale(days=0)
                    swept.sweep_huge([str(tree)])
                out = said.getvalue()
                status, _threat, result = statuses(engine)["yhit.img"]
                assert status == "incomplete" and "YARA couldn't decide 1 signature (Test.Crowded)" in result, \
                    f"a signature the YARA pass couldn't decide left no trace in the record: {result}"
                assert "couldn't decide 1 signature" in " ".join(out.split()), out
                # One pass couldn't decide it and the other (the weak signatures') didn't
                # finish: both are said.
                clamd.version += 1
                yara_answer["value"] = ([], "YARA pass of the 2 signatures with few known bytes in a row "
                                            "didn't finish: test")
                scan(sweep=True)
                status, _threat, result = statuses(engine)["yhit.img"]
                assert "couldn't decide 1 signature (Test.Crowded)" in result, \
                    f"what one pass couldn't decide was dropped when the other didn't finish: {result}"
                assert "few known bytes in a row didn't finish: test" in result, result
                # With a hit too, the hit stands and the undecided one is still said.
                clamd.version += 1
                yara_answer["value"] = ([("Test.Yara", 4096)], None)
                scan(sweep=True)
                status, _threat, result = statuses(engine)["yhit.img"]
                assert status == "infected" and "couldn't decide 1 signature (Test.Crowded)" in result, result
            finally:
                NoWorker.undecided = []
                yara_answer["value"] = ([], None)
            clamd.version += 1
            scan(sweep=True)
            assert "couldn't decide" not in statuses(engine)["yhit.img"][2], "only the file it was found in"

            # Both a slice and the YARA pass find something: both are kept. A
            # re-sweep whose YARA pass doesn't finish keeps YARA's signature.
            from ensign_scan.findings import signatures

            def both_signatures():
                with Session(engine) as session:
                    r = session.query(FileRecord).filter(FileRecord.filename == "both.img").one()
                    return signatures(session, [r])[r.id]
            (tree / "both.img").write_bytes(b"\0" * 1000 + b"EVIL" + b"\0" * (size - 1004))
            yara_answer["value"] = ([("Test.Yara", 4096)], None)
            scan(sweep=True)
            pair = [("Test.Evil", "clamav"), ("Test.Yara", ENGINE_CLAMAV_YARA)]
            assert both_signatures() == pair, both_signatures()
            clamd.version += 1
            yara_answer["value"] = ([], "YARA pass didn't finish: the YARA process was stopped")
            scan(sweep=True)
            assert both_signatures() == pair, f"YARA's signature stands: {both_signatures()}"
            clamd.version += 1
            yara_answer["value"] = ([], None)
            scan(sweep=True)
            assert both_signatures() == [("Test.Evil", "clamav")], both_signatures()
            (tree / "both.img").unlink()
        finally:
            Scanner._load_big_rules, Scanner._yara_one, scanner_mod.yarachild.Worker = real_yara
            (tree / "yhit.img").unlink()
        print("YARA pass hit kept test passed ✓")

        # --- newer signatures no longer match: back to "not fully scanned" -------------------
        clamd.version += 1
        clamd.fixed = True
        scan(sweep=True)
        st = statuses(engine)
        assert st["deep.img"][0] == "incomplete" and st["deep.img"][1] == TOO_BIG \
            and st["deep.img"][2].startswith("swept: "), st["deep.img"]
        clamd.fixed = False
        print("re-sweep after signature update test passed ✓")

        # --- a changed file is swept again from scratch -------------------------------------
        clamd.version += 1
        scan(sweep=True)   # EVIL matches again
        (tree / "deep.img").write_bytes(b"\0" * size)  # now clean bytes
        scan(sweep=True)
        assert statuses(engine)["deep.img"][0] == "incomplete"
        print("changed file test passed ✓")

        # --- re-sweep by days: an unchanged swept file waits until it is due -------------------
        def resweep_with(**kw):
            clamd.slices.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                Scanner(dataclasses.replace(config, **kw), clamd=clamd).sweep_huge([str(tree)])
            return bool(clamd.slices)

        assert not resweep_with(resweep_after_signature_updates=30, resweep_after_days=30), \
            "swept moments ago: not due"
        with Session(engine) as session:   # pretend the last sweep was 31 days ago
            session.query(FileRecord).filter(FileRecord.scan_result.like("swept:%")).update(
                {FileRecord.last_scanned: utcnow() - timedelta(days=31)}, synchronize_session=False)
            session.commit()
        assert not resweep_with(resweep_after_signature_updates=30, resweep_after_days=0), \
            "days trigger off: still not due"
        assert resweep_with(resweep_after_signature_updates=30, resweep_after_days=30), \
            "31 days since the last sweep: due, though the signatures barely moved"
        assert not resweep_with(resweep_after_signature_updates=30, resweep_after_days=30), \
            "just re-swept: not due again"
        print("re-sweep by days test passed ✓")


    # --- ClamAV's whole-file hash signatures, which the slices can't apply --------------------
    import hashlib  # noqa: E402

    from ensign_scan.scanner import SWEEP_HASH_MARK, SWEPT_HASH_MARK  # noqa: E402
    with tempfile.TemporaryDirectory() as d:
        tree, dbdir = Path(d, "tree"), Path(d, "clamav")
        tree.mkdir()
        dbdir.mkdir()
        size = 300 * 1024
        known = b"\1" * size                         # matches an any-size MD5 signature
        allowed = b"\2" * size                       # matches one, but is on the allowlist
        (tree / "known.img").write_bytes(known)
        (tree / "allowed.img").write_bytes(allowed)
        (tree / "other.img").write_bytes(b"\3" * size)
        md5 = lambda data: hashlib.md5(data).hexdigest()  # noqa: E731
        (dbdir / "local.hdb").write_text(f"{md5(known)}:*:Test.Known\n{md5(allowed)}:*:Test.Allowed\n")
        (dbdir / "local.fp").write_text(f"{md5(allowed)}:*:Allowed.File\n")
        Path(d, "data").mkdir()
        config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                        max_workers=2, resweep_after_signature_updates=1, resweep_after_days=0)
        s = Scanner(config, clamd=FakeClamd())
        s._rules_db_dir = lambda: dbdir
        with contextlib.redirect_stdout(io.StringIO()) as said:
            s.scan_tree(tree)
            s.sweep_huge([str(tree)])
        st = statuses(s.engine)
        assert st["known.img"][:2] == ("infected", "Test.Known.UNOFFICIAL"), st["known.img"]
        assert SWEEP_HASH_MARK in st["known.img"][2] and "MD5" in st["known.img"][2], st["known.img"]
        assert st["allowed.img"][0] == "incomplete", f"on ClamAV's allowlist: {st['allowed.img']}"
        assert st["other.img"][0] == "incomplete" and SWEPT_HASH_MARK in st["other.img"][2], st["other.img"]
        assert "hash signatures that can match files this large: 2" in said.getvalue(), said.getvalue()
        # A hash check that can't read the file never clears an earlier hit.
        real_hashes = scanner_mod._file_hashes

        def unreadable(fd, size, algorithms):
            raise OSError("Input/output error")
        scanner_mod._file_hashes = unreadable
        try:
            s2 = Scanner(config, clamd=FakeClamd())
            s2._rules_db_dir = lambda: dbdir
            s2.clamd.version += 1   # due for a re-sweep
            with contextlib.redirect_stdout(io.StringIO()):
                s2.sweep_huge([str(tree)])
        finally:
            scanner_mod._file_hashes = real_hashes
        st = statuses(s.engine)
        assert st["known.img"][:2] == ("infected", "Test.Known.UNOFFICIAL"), \
            f"an unfinished hash check cleared a hash hit: {st['known.img']}"
        assert "couldn't be checked" in st["other.img"][2] and SWEPT_HASH_MARK not in st["other.img"][2], \
            st["other.img"]
    print("hash signatures in the sweep test passed ✓")
finally:
    scanner_mod.clamscan_user, scanner_mod._SWEEP_SLICE_MAX = real
    fakescan.restore()

assert Config().sweep_huge_files is True, "on by default"
assert (Config().resweep_after_signature_updates, Config().resweep_after_days) == (30, 30)

# --- real clamd (CI) --------------------------------------------------------------------------
socket_path = os.environ.get("ENSIGN_TEST_CLAMD_SOCKET")
if not socket_path or not shutil.which("clamscan"):
    print("\nAll sweep tests passed ✓ (real-clamd test skipped: set ENSIGN_TEST_CLAMD_SOCKET, "
          "and install clamscan)")
    raise SystemExit(0)

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
    tree = Path(d, "tree")
    tree.mkdir()
    with open(tree / "huge.img", "wb") as fh:   # sparse: no disk used
        fh.truncate(2049 * 2**20)
        fh.seek(1536 * 2**20)
        fh.write(EICAR)
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"),
                    clamd_socket=socket_path, max_workers=2, sweep_huge_files=True)
    live = Scanner(config)
    with contextlib.redirect_stdout(io.StringIO()):
        live.scan_tree(tree)
        assert statuses(live.engine)["huge.img"][0] == "incomplete", "ClamAV refuses it whole"
        live.sweep_huge([str(tree)])
    status, threat, result = statuses(live.engine)["huge.img"]
    assert status == "infected" and "EICAR" in threat.upper() and result.startswith("sweep: "), \
        (status, threat, result)
    print("real clamscan sweep test passed ✓")

print("\nAll sweep tests passed ✓")

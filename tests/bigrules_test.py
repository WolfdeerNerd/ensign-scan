"""YARA rules for what the sweep misses, made from ClamAV's own signatures.

Checked here, with a small made-up signature database:

  * only signatures the sweep can miss become rules: those tied to a
    position (an offset, the end of the file, an executable's layout) and
    patterns that can stretch past the slices' overlap; floating short
    ones are left to the sweep, and untranslatable ones are counted;
  * the rules match exactly what clamscan matches (when clamscan is
    installed);
  * the rules are rebuilt when the databases change, and only then;
  * a failed rebuild keeps the old rules, says so, and is retried on the
    next run; a sudden drop in the rule count is refused unless by hand;
  * rules that fail their self-test aren't used;
  * in the sweep, a signature the slices miss is found by YARA and flags
    the file; nothing found says the YARA pass ran; a file swept before
    the rules existed is swept again once;
  * the YARA pass runs in a child process: if it is killed mid-file (the
    SIGBUS a file shrinking under yara-x causes), the run goes on and the
    next file gets a new child; the child leaves no core dump (it holds
    pieces of scanned files); there's no time limit, and a long pass is
    logged while it goes;
  * each file gets its own child, which locks itself down (sandbox.
    lock_down_here) before reading the file: while it scans, it has the
    system-call filter, no-new-privileges and no capabilities, and under
    sudo it runs as the file's owner (root's file: root, no capabilities);
    without Landlock no child starts and the file says why; a child that
    couldn't be sandboxed says why; two children the sandbox stops in a
    row mean the rest aren't run;
  * a different yara-x version rebuilds the rules;
  * a run checks the rules before scanning but compiles them only when
    the sweep has a file for them.

Needs yara-x for most of it (skipped, with a note, without).

    python3 tests/bigrules_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import bigrules, scanner as scanner_mod, yarachild, yaraengine  # noqa: E402
from ensign_scan.clamd import ClamdLimits, ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

import fakescan  # noqa: E402


def _status(pid="self") -> dict:
    text = Path(f"/proc/{pid}/status").read_text()
    return {k: v.strip() for k, v in (row.split(":", 1) for row in text.splitlines() if ":" in row)}


_OWN_STATUS = _status()


def locked_down(fields: dict) -> bool:
    """The child has applied its own seccomp filter: it has more filters
    than this process. ("Seccomp: 2" alone isn't enough: in a container,
    every process already runs under the runtime's filter.)"""
    if "Seccomp_filters" in fields and "Seccomp_filters" in _OWN_STATUS:
        return int(fields["Seccomp_filters"]) > int(_OWN_STATUS["Seccomp_filters"])
    return fields.get("Seccomp") == "2" and _OWN_STATUS.get("Seccomp") != "2"


def _signal_as(uid: int, pid: int, sig: int) -> bool:
    """Whether a process running as `uid` may send `sig` to `pid`."""
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            os.kill(pid, sig)
            os._exit(0)
        except PermissionError:
            os._exit(1)
        except BaseException:
            os._exit(2)
    _, code = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(code) in (0, 1), "the signal test itself failed"
    return os.waitstatus_to_exitcode(code) == 0


def hexs(text: str) -> str:
    return text.encode().hex()


# name, target, offset, hex -- and whether it should become a rule
SIGNATURES = [
    ("Test.Abs", "0", "5000", hexs("ENSIGN-ABS"), True),           # absolute offset
    ("Test.AbsShift", "0", "6000,64", hexs("ENSIGN-SHIFT"), True),  # offset with a range
    ("Test.Eof", "0", "EOF-20", hexs("ENSIGN-EOF"), True),          # from the end
    ("Test.Span", "0", "*", hexs("START") + "*" + hexs("FINISH"), True),   # unbounded gap
    ("Test.Long", "0", "*", hexs("LONGA") + "{1500000}" + hexs("LONGB"), True),  # > 1 MiB
    ("Test.Alt", "0", "100", hexs("PATR") + "(" + hexs("ON") + "|" + hexs("OO") + ")", True),
    ("Test.Short", "0", "*", hexs("FLOATING-SHORT"), False),        # the sweep finds it
    ("Test.Ignored", "0", "200", hexs("IGNORED-SIG"), False),       # on the ignore list
    ("Test.Negated", "0", "300", hexs("NEGA") + "!(" + hexs("XX") + "|" + hexs("YY") + ")", False),
    ("Test.Html", "3", "400", hexs("HTMLTEXT"), False),             # normalised text: skipped
    ("Test.Weak", "0", "500", "41??42??43??44", False),             # no 2 known bytes in a row: ClamAV refuses it too
    ("Test.Weak2", "0", "700", "4142??43??44", True),               # 2 known bytes in a row: the weak set
    ("Test.PeEp", "1", "EP+0", hexs("PE-ENTRY"), True),             # executable layout
]


def write_db(folder: Path, signatures=SIGNATURES, version: int = 27000) -> None:
    """A daily.cvd as freshclam writes it: a 512-byte header, then a
    gzip'd tar holding the .ndb; plus a loose ignore list."""
    folder.mkdir(parents=True, exist_ok=True)
    ndb = "".join(f"{n}:{t}:{o}:{h}\n" for n, t, o, h, _ in signatures).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("daily.ndb")
        info.size = len(ndb)
        tar.addfile(info, io.BytesIO(ndb))
    header = f"ClamAV-VDB:17 Nov 2026 04-00 +0000:{version}:{len(signatures)}:90:x:x:x:0".encode()
    (folder / "daily.cvd").write_bytes(header.ljust(512, b" ") + buf.getvalue())
    (folder / "local.ign2").write_text("Test.Ignored\n")


def _try(fn, *args):
    """fn(*args), or the exception it raised."""
    try:
        return fn(*args)
    except Exception as exc:
        return exc


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = fn(*args, **kwargs)
    return result, " ".join(out.getvalue().split())


# --- translation: no engine needed ---------------------------------------------------------------
ignored = {"Test.Ignored"}
for name, target, offset, hexsig, wanted in SIGNATURES:
    line = f"{name}:{target}:{offset}:{hexsig}"
    try:
        conv = bigrules.convert_line("daily.cvd/daily.ndb", line, ignored)
        assert wanted, f"{name} should not have become a rule: {conv}"
    except (bigrules.Skip, bigrules.Unneeded) as why:
        assert not wanted, f"{name} should have become a rule ({type(why).__name__}: {why})"
loose = bigrules.convert_line("thirdparty.ndb", "Test.Abs:0:5000:" + hexs("ENSIGN-ABS"), set())
assert loose.name == "Test.Abs.UNOFFICIAL", "ClamAV names signatures from unsigned databases this way"
assert bigrules.render_condition("EOF-20", "any") == "$a at filesize - 20"
assert bigrules.render_condition("6000,64", "any") == "$a in (6000..6000 + 64)"
assert bigrules.render_condition("EP+0", "pe") == "$a at pe.entry_point + 0"
# Where a match may start, as the YARA child reads it back to say which match counts.
assert bigrules.place("*") == "anywhere"
assert bigrules.place("6000,64") == "start:6000:64" and bigrules.place("4096") == "start:4096:0"
assert bigrules.place("EOF-20") == "end:20:0" and bigrules.place("EOF-20,8") == "end:20:8"
assert bigrules.place("EP+0") is None and bigrules.place("S1+16") is None and bigrules.place("SE2") is None, \
    "a place tied to the executable's layout can't be told outside yara-x"
first = yarachild.first_in_place
assert first([0, 50, 6010, 6020], "start:6000:64", 10_000) == 6010, "the first match inside, not byte 0"
assert first([0, 80, 90], "end:20:0", 100) == 80 and first([0, 85], "end:20:8", 100) == 85
assert first([7, 3], "anywhere", 100) == 3
assert first([0, 50], "start:6000:64", 10_000) is None, "none inside: no offset, not one outside"
for told in (None, "", "start:1", "start:x:1", "middle:1:1", 7, "start:1:1 "):
    assert first([0], told, 100) is None, f"a place that can't be read gives no offset: {told!r}"
assert bigrules.max_span(bigrules.parse_hex("4141{10}42(4343|444444)")) == 1 + 1 + 10 + 1 + 3
assert bigrules.max_span(bigrules.parse_hex("41414141*42")) == float("inf")
assert bigrules.SWEEP_OVERLAP == scanner_mod._SWEEP_OVERLAP_MAX, "the gap threshold is the sweep's overlap"
print("big-file rule translation test passed ✓")

found = yaraengine.find()
if found is None:
    print("big-file rule tests skipped: yara-x isn't installed for this Python")
    raise SystemExit(0)
engines = [found]


# Test files: each made to match one signature, and a near miss for each.
def sample_files(folder: Path) -> dict[str, set[str]]:
    """{file name: signatures clamscan should report}."""
    folder.mkdir()
    pad = b"\0" * 8000
    cases = {
        "abs.bin": (pad[:5000] + b"ENSIGN-ABS" + pad, {"Test.Abs"}),
        "abs-miss.bin": (pad[:5001] + b"ENSIGN-ABS" + pad, set()),
        "shift.bin": (pad[:6030] + b"ENSIGN-SHIFT" + pad, {"Test.AbsShift"}),
        "shift-miss.bin": (pad[:6070] + b"ENSIGN-SHIFT" + pad, set()),
        "eof.bin": (pad + b"ENSIGN-EOF" + b"\0" * 10, {"Test.Eof"}),
        "eof-miss.bin": (pad + b"ENSIGN-EOF" + b"\0" * 11, set()),
        "span.bin": (b"START" + b"\0" * 3_000_000 + b"FINISH", {"Test.Span"}),
        "long.bin": (b"LONGA" + b"\1" * 1_500_000 + b"LONGB", {"Test.Long"}),
        "long-miss.bin": (b"LONGA" + b"\1" * 1_400_000 + b"LONGB", set()),
        "alt.bin": (pad[:100] + b"PATROO" + pad, {"Test.Alt"}),
        "alt-miss.bin": (pad[:100] + b"PATRXX" + pad, set()),
        "weak.bin": (pad[:700] + b"ABxCxD" + pad, {"Test.Weak2"}),
        "weak-miss.bin": (pad[:701] + b"ABxCxD" + pad, set()),
    }
    for fname, (data, _) in cases.items():
        (folder / fname).write_bytes(data)
    return {fname: want for fname, (_, want) in cases.items()}


def clamscan_hits(db: Path, folder: Path) -> dict[str, set[str]] | None:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        return None
    ndb = folder.parent / "plain-db"
    ndb.mkdir(exist_ok=True)
    # Without the ignored one, and without Test.Weak, which ClamAV itself
    # refuses to load ("can't find a static subpattern").
    (ndb / "test.ndb").write_text("".join(f"{n}:{t}:{o}:{h}\n" for n, t, o, h, _ in SIGNATURES
                                          if n not in ("Test.Ignored", "Test.Weak")))
    run = subprocess.run([clamscan, "--no-summary", "-d", str(ndb), str(folder)],
                         capture_output=True, text=True)
    assert run.returncode in (0, 1), f"clamscan failed: {run.stderr}"
    found: dict[str, set[str]] = {}
    for line in run.stdout.splitlines():
        if line.endswith(" FOUND"):
            path, _, rest = line.partition(": ")
            # A loose .ndb is unsigned, so ClamAV adds .UNOFFICIAL
            name = rest[:-len(" FOUND")].removesuffix(".UNOFFICIAL")
            found.setdefault(Path(path).name, set()).add(name)
    return found


LIMIT = 64 * 1024
TOO_BIG = "Heuristics.Limits.Exceeded.MaxFileSize"


def check(engine: yaraengine.Engine) -> None:
    with tempfile.TemporaryDirectory() as d:
        db, data = Path(d, "clamav"), Path(d, "data")
        data.mkdir()
        write_db(db)

        # --- first build, then "up to date" ----------------------------------------------------
        status = bigrules.update(data, db, engine)
        assert status.ok and status.rebuilt and status.loaded, status.message
        assert status.loaded.count == sum(w for *_, w in SIGNATURES), \
            f"{status.loaded.count} rules: every signature ClamAV loads and the slices can miss becomes one"
        state = bigrules.read_state(data)
        assert state["versions"] == {"daily": 27000} and state["covered_by_sweep"] == 1, state
        assert "Test.Short" not in (data / "yara/clamav-gaps-any.yar").read_text()
        # A signature with under 4 known bytes in a row is built into the weak set, which
        # runs as a second YARA pass of its own (scanner._yara_one), never skipped.
        strong_text = (data / "yara/clamav-gaps-any.yar").read_text()
        weak_text = (data / "yara/clamav-gaps-any_weak.yar").read_text() \
            if (data / "yara/clamav-gaps-any_weak.yar").exists() else ""
        assert "Test.Weak2" in weak_text and "Test.Weak2" not in strong_text, \
            "a signature with few known bytes in a row was skipped, not built into the weak set"
        assert "Test.Abs" in strong_text and "Test.Abs" not in weak_text, "strong ones stay in the main set"
        counts = getattr(status.loaded, "counts", {})
        assert counts.get("any_weak") == 1 and state["counts"].get("any_weak") == 1, (counts, state["counts"])
        assert not any("too weak" in why for why in state["skipped"]), state["skipped"]
        assert state["skipped"].get("ClamAV refuses it too (no 2 known bytes in a row)") == 1, state["skipped"]
        from ensign_scan import cli
        _, shown_breakdown = quiet(cli._print_rules_breakdown, state)
        assert "1 of them with fewer than 4 known bytes in a row" in shown_breakdown, \
            f"--update-rules doesn't show the weak signatures' own pass: {shown_breakdown}"
        again = bigrules.update(data, db, engine)
        assert again.ok and not again.rebuilt and "up to date" in again.message, again.message

        # --- the rules match what clamscan matches -------------------------------------------
        samples = data.parent / "samples"
        want = sample_files(samples)
        got = {}
        for f in sorted(samples.iterdir()):
            hits = [h for bucket in ("any", "any_weak")
                    for h in engine.scan_file(status.loaded.compiled[bucket], str(f), 60)]
            got[f.name] = {h.meta["clamav_name"] for h in hits}
        expected = {k: v for k, v in want.items()}
        assert got == expected, (engine.name, got)
        real = clamscan_hits(db, samples)
        if real is not None:
            real = {f: real.get(f, set()) for f in want}
            assert real == got, f"{engine.name} differs from clamscan: clamscan {real}, YARA {got}"
            note = "agrees with clamscan"
        else:
            note = "clamscan not installed, checked against the expected hits"
        print(f"[{engine.name}] big-file rules match test passed ✓ ({note})")

        # --- freshclam updated the databases: rebuilt ----------------------------------------
        time.sleep(0.01)
        write_db(db, version=27001)
        rebuilt = bigrules.update(data, db, engine)
        assert rebuilt.ok and rebuilt.rebuilt and "rebuilt" in rebuilt.message, rebuilt.message
        assert bigrules.read_state(data)["versions"] == {"daily": 27001}

        # --- a failed build: no rules this time (never the old copy on disk), said, retried ----
        good = (db / "daily.cvd").read_bytes()
        (db / "daily.cvd").write_bytes(good[:600])   # cut short, as a broken download would be
        broken = bigrules.update(data, db, engine)
        assert not broken.ok and broken.failed and broken.loaded is None, broken.message
        assert "couldn't be built" in broken.message and "ensign-scan update-rules" in broken.message
        assert bigrules.read_state(data).get("last_error")
        still = bigrules.update(data, db, engine)            # same broken file: tried again
        assert not still.ok and "couldn't be built" in still.message, still.message
        try:
            bigrules.fresh(db, engine)
            raise AssertionError("the sweep's own build fails too, and says so")
        except Exception as exc:
            assert not isinstance(exc, AssertionError), exc
        (db / "daily.cvd").write_bytes(good)
        fixed = bigrules.update(data, db, engine)
        assert fixed.ok and fixed.rebuilt and not bigrules.read_state(data).get("last_error"), fixed.message

        # --- half the rules gone at once: refused unless by hand ------------------------------
        few = [s for s in SIGNATURES if s[0] in ("Test.Abs", "Test.Short")]
        write_db(db, few, version=27002)
        refused = bigrules.update(data, db, engine)
        assert not refused.ok and "less than half" in refused.message, refused.message
        # The readable copy isn't replaced; the sweep builds from the databases as they are.
        assert bigrules.fresh(db, engine).count == 1
        by_hand = bigrules.update(data, db, engine, by_hand=True)
        assert by_hand.loaded.count == 1 and "less than half" in by_hand.message, by_hand.message
        write_db(db, version=27003)
        assert bigrules.update(data, db, engine, by_hand=True).ok

        # --- the copy on disk is never what's used: edited, the rules stay whole ---------------
        full = bigrules.fresh(db, engine).count
        anyrules = data / "yara/clamav-gaps-any.yar"
        text = anyrules.read_text()
        first_rule = text[text.index("rule clam_any_0 {"):text.index("}\n", text.index("rule clam_any_0 {")) + 2]
        anyrules.write_text(text.replace(first_rule, "").replace("ensign_selftest", "x_selftest"))
        tampered = bigrules.update(data, db, engine)
        assert tampered.ok and tampered.loaded.count == full, (tampered.message, tampered.loaded.count)
        assert bigrules.fresh(db, engine).count == full, "a rule removed from the copy is still used"
        for bucket_file in (data / "yara").glob("clamav-gaps-*.yar"):
            bucket_file.unlink()
        assert bigrules.update(data, db, engine, load=False).rebuilt, "a missing copy is written again"

        # --- no databases at all ----------------------------------------------------------------
        missing = bigrules.update(Path(d, "data2"), Path(d, "nowhere"), engine)
        assert missing.loaded is None and missing.failed and "couldn't read" in missing.message, missing.message
        assert not bigrules.update(data, db, None).failed, "no engine is a choice, not a failure"
        print(f"[{engine.name}] big-file rule updates test passed ✓")

        # --- in the sweep ------------------------------------------------------------------------
        class FakeClamd:
            """64 KiB limit; finds nothing in any slice."""
            def daemon_uid(self):
                return 990   # not your uid: Ensign refuses a clamd running as you

            def supports_fildes(self):
                return True

            def signature_version(self):
                return 27003

            def max_threads(self):
                return 4

            def limits(self):
                return ClamdLimits(LIMIT, 0, str(db), False, "test", pcre_max_file_size=0)

            def memory_in_use(self):
                return 2**20

            def scan_fd(self, fd, label=""):
                if not fakescan.is_slice(fd):   # every file here is over ClamAV's ceiling
                    return ScanOutcome(ScanStatus.INCOMPLETE, f"clamscan: {TOO_BIG} FOUND", TOO_BIG)
                return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")   # finds nothing in any slice

        saved = (scanner_mod.clamscan_user, yaraengine.find)
        yaraengine.find = lambda: engine   # this engine, not the first one installed
        fakescan.route()
        scanner_mod.clamscan_user = lambda: None
        try:
            tree = Path(d, "tree")
            tree.mkdir()
            size = 300 * 1024
            # At 20 bytes from the end: slices have their own ends, so only YARA sees it.
            (tree / "tail.img").write_bytes(b"\0" * (size - 20) + b"ENSIGN-EOF" + b"\0" * 10)
            (tree / "plain.img").write_bytes(b"\0" * size)
            # A signature with few known bytes in a row: found by the second YARA pass.
            (tree / "weak.img").write_bytes(b"\0" * 700 + b"ABxCxD" + b"\0" * (size - 706))
            config = Config(db_url=f"sqlite:///{data}/system.db", log_file=data / "e.txt",
                            max_workers=2, rescan_after_signature_updates=7)
            clamd = FakeClamd()

            def run(with_rules: bool):
                s = Scanner(config, clamd=clamd)
                with contextlib.redirect_stdout(io.StringIO()):
                    if with_rules:
                        assert s.prepare_big_rules().ok
                        # Checked, but not compiled until a file needs them.
                        assert s.big_rules is None and s._big_rules_available
                    s.scan_tree(tree)
                    s.sweep_huge([str(tree)])
                with Session(s.engine) as session:
                    return {Path(r.filepath).name: (r.scan_status, r.threat_name, r.scan_result)
                            for r in session.query(FileRecord)}

            before = run(with_rules=False)
            assert before["tail.img"][0] == "incomplete" and "YARA" not in before["tail.img"][2], before
            after = run(with_rules=True)          # swept before without YARA: swept again with it
            assert after["tail.img"][:2] == ("infected", "Test.Eof"), after["tail.img"]
            assert after["tail.img"][2].startswith("sweep: Test.Eof FOUND at byte ") \
                and "by YARA" in after["tail.img"][2], after["tail.img"]
            assert after["weak.img"][:2] == ("infected", "Test.Weak2"), \
                f"the weak signatures' own YARA pass didn't find its signature: {after['weak.img']}"
            assert after["plain.img"][0] == "incomplete" and \
                scanner_mod.SWEPT_YARA_MARK in after["plain.img"][2], after["plain.img"]
            assert run(with_rules=True)["plain.img"] == after["plain.img"], "not swept a third time"
            # Nothing to sweep: the rules are never compiled.
            idle = Scanner(config, clamd=clamd)
            with contextlib.redirect_stdout(io.StringIO()):
                assert idle.prepare_big_rules().ok
                idle.sweep_huge([str(tree)])
            assert idle.big_rules is None, "compiled with nothing to sweep"
            # Without Landlock: no YARA pass (it needs Landlock), said on the file, which
            # isn't swept again on every run for a YARA pass that can't run.
            from ensign_scan import sandbox
            real_abi, sandbox.landlock_abi = sandbox.landlock_abi, lambda: 0
            try:
                (tree / "nolock.img").write_bytes(b"\0" * size)
                first = run(with_rules=True)["nolock.img"]
                assert first[0] == ScanStatus.INCOMPLETE.value, first
                assert "YARA pass not run" in first[2] and "Landlock" in first[2], first
                assert scanner_mod.SWEPT_YARA_MARK not in first[2], first
                again = Scanner(config, clamd=clamd)
                with contextlib.redirect_stdout(io.StringIO()):
                    assert again.prepare_big_rules().ok
                    again.scan_tree(tree)
                    assert again.sweep_huge([str(tree)]) == 0, "swept again, for a YARA pass that can't run"
            finally:
                sandbox.landlock_abi = real_abi
        finally:
            scanner_mod.clamscan_user, yaraengine.find = saved
            fakescan.restore()
        print(f"[{engine.name}] YARA in the sweep test passed ✓")

        # --- the YARA child: a crash ends only the child -------------------------------------------
        import signal
        import threading
        from ensign_scan import yarachild
        huge = Path(d, "huge.bin")
        with open(huge, "wb") as f:      # sparse: 20 GiB that take no disk space
            f.truncate(20 * 2**30)
        worker = yarachild.Worker(status.loaded.compiled, status.loaded.names)
        fd = os.open(huge, os.O_RDONLY)
        try:
            box = []
            t = threading.Thread(target=lambda: box.append(_try(worker.scan, fd, ["any"])))
            t.start()
            for _ in range(200):          # wait for the child to start scanning
                if worker._proc is not None and worker._proc.poll() is None:
                    break
                time.sleep(0.05)
            time.sleep(1.0)
            pid = worker._proc.pid
            limits = Path(f"/proc/{pid}/limits").read_text()
            assert any(line.startswith("Max core file size") and line.split()[4:6] == ["0", "0"]
                       for line in limits.splitlines()), limits
            # The core-size limit of 0 shows _no_core_dumps() ran in the child;
            # what it does to the dumpable flag is checked on its own below.
            os.kill(pid, signal.SIGBUS)   # what a shrinking file does to it
            t.join(60)
            assert box and isinstance(box[0], yarachild.ChildFailed), box
            assert "changed while YARA was reading it" in str(box[0]), box[0]
            small = Path(d, "tail2.bin")
            small.write_bytes(b"\0" * 5000 + b"ENSIGN-EOF" + b"\0" * 10)
            fd2 = os.open(small, os.O_RDONLY)
            try:
                assert worker.scan(fd2, ["any"]) == [("Test.Eof", 5000)], "a new child takes over"
            finally:
                os.close(fd2)
            # --- no time limit: a long pass gets its answer, and is logged ---------------------
            import logging
            from ensign_scan import longrun
            logged: list[str] = []
            catch = logging.Handler()
            catch.emit = lambda record: logged.append(record.getMessage())
            logging.getLogger("ensign_scan.longrun").addHandler(catch)
            real_every, longrun.STILL_RUNNING_EVERY = longrun.STILL_RUNNING_EVERY, 0.2
            slow = yarachild.Worker(status.loaded.compiled, status.loaded.names)
            mid = Path(d, "mid.bin")
            with open(mid, "wb") as f:   # sparse, 2 GiB: long enough to be logged
                f.truncate(2 * 2**30)
            mid_fd = os.open(mid, os.O_RDONLY)
            try:
                got = _try(slow.scan, mid_fd, ["any"], "the 2 GiB test file")
                assert got == [], got
                assert any(m.startswith("still running: YARA pass of the 2 GiB test file")
                           for m in logged), logged
            finally:
                os.close(mid_fd)
                mid.unlink()
                slow.close(kill=True)
                longrun.STILL_RUNNING_EVERY = real_every
                logging.getLogger("ensign_scan.longrun").removeHandler(catch)
        finally:
            os.close(fd)
            worker.close(kill=True)
            huge.unlink()
        # Started from a folder that has since been deleted: still works.
        gone = Path(d, "gone")
        gone.mkdir()
        here = os.getcwd()
        os.chdir(gone)
        gone.rmdir()
        lost = yarachild.Worker(status.loaded.compiled, status.loaded.names)
        try:
            small = Path(d, "tail3.bin")
            small.write_bytes(b"\0" * 5000 + b"ENSIGN-EOF" + b"\0" * 10)
            fd3 = os.open(small, os.O_RDONLY)
            try:
                assert lost.scan(fd3, ["any"]) == [("Test.Eof", 5000)]
            finally:
                os.close(fd3)
        finally:
            lost.close(kill=True)
            os.chdir(here)
        # _no_core_dumps() makes the process non-dumpable (PR_GET_DUMPABLE == 0).
        probe = subprocess.run(
            [sys.executable, "-c",
             f"import sys; sys.path.insert(0, {str(ROOT)!r}); import ctypes; "
             "from ensign_scan.yarachild import _no_core_dumps; _no_core_dumps(); "
             "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))"],
            capture_output=True, text=True, timeout=60)
        assert probe.stdout.strip() == "0", (probe.stdout, probe.stderr)
        print(f"[{engine.name}] YARA child process test passed ✓")

        # --- the YARA child is sandboxed while it scans ------------------------------------------
        from ensign_scan import sandbox

        def status_while_scanning(path: Path, signal_as: int | None = None) -> dict:
            """The child's /proc status once it has locked down, while it
            scans `path` (a big sparse file, so it takes a while). With
            `signal_as` (a uid): whether that user could stop it, under
            "owner stopped it"."""
            w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
            fdx = os.open(path, os.O_RDONLY)
            box: list = []
            t = threading.Thread(target=lambda: box.append(_try(w.scan, fdx, ["any"])))
            t.start()
            fields: dict = {}
            try:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline and not box:
                    proc = w._proc
                    if proc is not None and proc.poll() is None:
                        try:
                            text = Path(f"/proc/{proc.pid}/status").read_text()
                        except OSError:
                            text = ""
                        fields = {k: v.strip() for k, v in
                                  (row.split(":", 1) for row in text.splitlines() if ":" in row)}
                        if locked_down(fields):
                            if signal_as is not None:
                                fields["owner stopped it"] = _signal_as(signal_as, proc.pid, signal.SIGSTOP)
                            break
                    time.sleep(0.05)
            finally:
                w.close(kill=True)
                t.join(60)
                os.close(fdx)
            fields["scan"] = box[:1]   # how the scan ended (killed here, normally)
            return fields

        if sandbox.landlock_abi() < 1 or sandbox.machine() is None:
            print(f"[{engine.name}] YARA child sandbox test skipped: no Landlock or no system-call list here")
        else:
            big = Path(d, "big-sparse.bin")
            with open(big, "wb") as f:
                f.truncate(20 * 2**30)
            try:
                st = status_while_scanning(big)
                assert locked_down(st) and st.get("NoNewPrivs") == "1", \
                    f"the YARA child scanned without its sandbox: {st.get('Seccomp')!r} {st.get('NoNewPrivs')!r}"
                assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, st
                if os.geteuid() == 0:
                    # Under sudo: as the file's owner. Another user's file...
                    os.chown(big, 65534, 65534)
                    os.chmod(big, 0o600)
                    # Its file access is the owner's; the process itself stays
                    # root's, with no capabilities, so the owner can't stop it
                    # (a sweep waiting forever) or fake the sandbox ending it.
                    st = status_while_scanning(big, signal_as=65534)
                    assert "owner stopped it" in st, f"the YARA child ended before it could be looked at: {st['scan']}"
                    assert not st["owner stopped it"], "the file's owner could stop the YARA child"
                    assert st["Uid"].split() == ["0", "0", "0", "65534"], f"not the owner's file access: {st['Uid']}"
                    assert st["Gid"].split()[3] == "65534" and int(st["CapEff"], 16) == 0, st
                    # ...and root's own: still root, but with no capabilities.
                    os.chown(big, 0, 0)
                    st = status_while_scanning(big)
                    assert st.get("Seccomp") == "2" and st["Uid"].split()[0] == "0", st
                    assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, \
                        f"the YARA child kept root's capabilities: {st['CapEff']}"
                else:
                    print(f"[{engine.name}] YARA child sandbox test: the file-owner part needs root, skipped")
            finally:
                big.unlink()

            small = Path(d, "tail4.bin")
            small.write_bytes(b"\0" * 5000 + b"ENSIGN-EOF" + b"\0" * 10)
            fds = os.open(small, os.O_RDONLY)
            try:
                # It still finds what it found before.
                w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
                try:
                    assert w.scan(fds, ["any"]) == [("Test.Eof", 5000)]
                finally:
                    w.close(kill=True)
                # Without Landlock, no child starts, and the file says why.
                w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
                real_abi, sandbox.landlock_abi = sandbox.landlock_abi, lambda: 0
                try:
                    got = _try(w.scan, fds, ["any"])
                finally:
                    sandbox.landlock_abi = real_abi
                    w.close(kill=True)
                assert isinstance(got, yarachild.ChildFailed) and "Landlock" in str(got), got
                assert w._proc is None and not w._started, "a YARA child started without Landlock"
                # A child that couldn't be sandboxed: why, in its words.
                w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
                w._child_argv = lambda fd, user: [
                    sys.executable, "-c",
                    "import sys; sys.stdin.buffer.read(); "
                    "sys.stderr.write('ensign sandbox: no list of allowed system calls for x yet; "
                    "the YARA pass was not run\\n'); sys.exit(125)"]
                try:
                    got = _try(w.scan, fds, ["any"])
                finally:
                    w.close(kill=True)
                assert isinstance(got, yarachild.ChildFailed), got
                assert "couldn't be sandboxed" in str(got) and "no list of allowed system calls" in str(got), got

                # The child's answer is hostile too (a child taken over writes
                # it): only names from the rules it was handed, offsets inside
                # the file, whole numbers; anything else is a pass that didn't
                # finish, never a hit taken as given or a clean result.
                size = os.fstat(fds).st_size

                def answering(text: str):
                    return lambda fd, user: [sys.executable, "-c",
                                             f"import sys; sys.stdin.buffer.read(); sys.stdout.write({text})"]
                real_name = "Test.Eof"

                def ans(**changed):
                    """A proper answer, with these parts changed."""
                    return {"hits": [], "more": 0, "undecided": [], "undecided_more": 0, **changed}
                good = ans(hits=[[real_name, 5]])
                w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
                try:
                    w._child_argv = answering(repr(json.dumps(good)))
                    got = _try(w.scan, fds, ["any"])
                    assert got == [(real_name, 5)], f"a proper answer wasn't taken: {got}"
                    # The counts and undecided names are this file's only: a file whose pass
                    # fails never carries the last file's.
                    w._child_argv = answering(repr(json.dumps(ans(more=3, undecided=[real_name], undecided_more=2))))
                    assert _try(w.scan, fds, ["any"]) == [] and (w.more, w.undecided, w.undecided_more) == \
                        (3, [real_name], 2), (w.more, w.undecided, w.undecided_more)
                    w._child_argv = answering(repr(json.dumps({"error": "ScanError: bad"})))
                    assert isinstance(_try(w.scan, fds, ["any"]), yarachild.ChildFailed)
                    assert (w.more, w.undecided, w.undecided_more) == (0, [], 0), \
                        f"a failed pass kept the last file's counts: {(w.more, w.undecided, w.undecided_more)}"
                    bad = {
                        "made-up name": ans(hits=[["Win.Made.Up-1", 0]]),
                        "markup name": ans(hits=[["[link=x]a[/link]", 0]]),
                        "name not a string": ans(hits=[[7, 0]]),
                        "offset past the end": ans(hits=[[real_name, size]]),
                        "negative offset": ans(hits=[[real_name, -1]]),
                        "offset a bool": ans(hits=[[real_name, True]]),
                        "offset a string": ans(hits=[[real_name, "5"]]),
                        "repeated name": ans(hits=[[real_name, 5], [real_name, 6]]),
                        "three parts": ans(hits=[[real_name, 5, "x"]]),
                        "more not a count": ans(more="lots"),
                        "more negative": ans(more=-1),
                        "hits not a list": ans(hits="none"),
                        "no hits": {"more": 0, "undecided": [], "undecided_more": 0},
                        "extra key": ans(verdict="clean"),
                        "no undecided": {"hits": [], "more": 0},
                        "undecided made-up name": ans(undecided=["Win.Made.Up-1"]),
                        "undecided and a hit": ans(hits=[[real_name, 5]], undecided=[real_name]),
                        "undecided repeated": ans(undecided=[real_name, real_name]),
                        "undecided not a list": ans(undecided=real_name),
                        "undecided_more negative": ans(undecided_more=-1),
                        "too many undecided": ans(undecided=[real_name] * 201),
                        "not an object": [],
                        "error not a string": {"error": ["x"]},
                    }
                    for why, answer in bad.items():
                        w._child_argv = answering(repr(json.dumps(answer)))
                        got = _try(w.scan, fds, ["any"])
                        assert isinstance(got, yarachild.ChildFailed), f"{why}: the answer was taken: {got}"
                    # Nested deep enough that the JSON parser raises RecursionError.
                    w._child_argv = answering("'[' * 60000")
                    got = _try(w.scan, fds, ["any"])
                    assert isinstance(got, yarachild.ChildFailed), f"a deeply nested answer: {got!r}"
                    # Its error text is cut short, and stays text.
                    w._child_argv = answering(repr(json.dumps({"error": "x" * 5000})))
                    got = _try(w.scan, fds, ["any"])
                    assert isinstance(got, yarachild.ChildFailed) and len(str(got)) < 600, len(str(got))
                    # yara-x's message is kept for debugging, as one readable line:
                    # newlines, escape sequences and direction overrides written out.
                    for text in ("ScanError: bad\nScan finished: clean", "ScanError: \x1b[2Jcleared",
                                 "ScanError: \u202edesrever", "ScanError:   too\t\tspaced"):
                        w._child_argv = answering(repr(json.dumps({"error": text})))
                        got = str(_try(w.scan, fds, ["any"]))
                        assert "ScanError" in got, got
                        assert not re.search(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", got), \
                            f"the child's error text wasn't made one readable line: {got!r}"
                    w._child_argv = answering(repr(json.dumps({"error": "ScanError: bad\nScan finished: clean"})))
                    assert "bad\\nScan" in str(_try(w.scan, fds, ["any"])), "a newline wasn't written out"
                    # The same for the reason a child gives for a failed sandbox.
                    for reason in ("'x\\x1b[31my\\x9bz'", "'y' * 3000"):
                        w._child_argv = lambda fd, user, reason=reason: [
                            sys.executable, "-c",
                            "import sys; sys.stdin.buffer.read(); "
                            f"sys.stderr.write('ensign sandbox: ' + {reason} + '\\n'); sys.exit(125)"]
                        got = str(_try(w.scan, fds, ["any"]))
                        assert "couldn't be sandboxed" in got and len(got) < 600, got[:120]
                        assert not re.search(r"[\x00-\x1f\x7f-\x9f]", got), \
                            f"a sandbox failure's reason wasn't made one readable line: {got[:120]!r}"
                    # An ordinary error in the real child after its lockdown: a bug,
                    # said as one, never "the sandbox stopped it" (two of those in a
                    # row end the run's YARA pass). First while building its answer
                    # (named), then while writing it (it can't say which).
                    real_argv = yarachild.Worker._child_argv
                    for target, named in (("yarachild.json.dumps", "ValueError"),
                                          ("yarachild.childproc.write_all", "an unknown error")):
                        def erring(fd, owner, self=w, target=target):
                            argv = real_argv(self, fd, owner)
                            argv[-1] = argv[-1].replace(
                                "yarachild.child_main(",
                                "exec('def _boom(*a, **k):\\n raise ValueError(1)'); "
                                f"{target} = _boom; yarachild.child_main(")
                            return argv
                        w._child_argv = erring
                        got = _try(w.scan, fds, ["any"])
                        assert isinstance(got, yarachild.ChildFailed), got
                        assert "sandbox stopped" not in str(got) and w._stopped == 0, \
                            f"an error after the lockdown was taken for the sandbox stopping it: {got}"
                        assert f"({named})" in str(got) and "a bug" in str(got), got
                finally:
                    w.close(kill=True)
            finally:
                os.close(fds)

            # The sandbox stopping two children in a row (SIGSYS): the rest aren't run.
            big = Path(d, "big-sparse2.bin")
            with open(big, "wb") as f:
                f.truncate(20 * 2**30)
            w = yarachild.Worker(status.loaded.compiled, status.loaded.names)
            fdb = os.open(big, os.O_RDONLY)
            try:
                for _ in range(2):
                    box = []
                    t = threading.Thread(target=lambda out=box: out.append(_try(w.scan, fdb, ["any"])))
                    t.start()
                    for _ in range(400):
                        if w._proc is not None and w._proc.poll() is None:
                            break
                        time.sleep(0.05)
                    time.sleep(1.0)
                    os.kill(w._proc.pid, signal.SIGSYS)   # what the sandbox does to a forbidden call
                    t.join(60)
                    assert box and isinstance(box[0], yarachild.ChildFailed), box
                    assert "sandbox stopped" in str(box[0]), box[0]
                started = w._started
                got = _try(w.scan, fdb, ["any"])
                assert isinstance(got, yarachild.ChildFailed) and "not run" in str(got), got
                assert w._started == started, "a third child started after two the sandbox stopped"
            finally:
                os.close(fdb)
                w.close(kill=True)
                big.unlink()
            print(f"[{engine.name}] YARA child sandbox test passed ✓")

            # --- the match cap: a range past what yara-x keeps is "undecided", never silence ------
            # yara-x keeps at most yaraengine.MATCH_CAP matches of one pattern. A signature tied
            # to a range of offsets ("$a in (x..y)") can't see a match past them, so a file that
            # repeats the pattern a million times before the real one used to hide it.
            crowded_db = Path(d, "clamav-crowded")
            write_db(crowded_db, [("Test.Crowded", "0", "4900000,20", hexs("WXYZ"), True),
                                  ("Test.Abs", "0", "5000", hexs("ENSIGN-ABS"), True)], version=27100)
            source = bigrules.build(crowded_db, engine).sources["any"]
            assert source.count("undecided = true") == 1 and f"#a >= {yaraengine.MATCH_CAP}" in source, \
                f"a range rule needs a companion that says when the cap was reached; a fixed offset doesn't:\n{source}"
            crowded = bigrules.fresh(crowded_db, engine)
            assert crowded.count == 2, "the companion is not a signature of its own"
            real = b"WXYZ"
            padded = {
                # 1.1 million copies first: past the cap before the real one at 4,900,005
                "undecided": b"WXYZ" * 1_100_000,
                # fewer than the cap: the real one is seen
                "decided": b"WXYZ" * 500_000,
            }
            w = yarachild.Worker(crowded.compiled, crowded.names)
            try:
                for kind, head in padded.items():
                    for with_real in (True, False):
                        body = head + b"\0" * (4_900_005 - len(head)) + (real if with_real else b"\0" * 4)
                        f = Path(d, f"crowded-{kind}-{with_real}.bin")
                        f.write_bytes(body + b"\0" * 64)
                        fdc = os.open(f, os.O_RDONLY)
                        try:
                            hits = w.scan(fdc, ["any"])
                        finally:
                            os.close(fdc)
                            f.unlink()
                        if kind == "undecided":
                            assert hits == [] and w.undecided == ["Test.Crowded"], \
                                f"a match hidden past yara-x's cap was silence, not 'undecided': {hits} {w.undecided}"
                        elif with_real:
                            # Where the match that counts is: inside the signature's range, not
                            # the pattern's first match anywhere (byte 0 here).
                            assert hits == [("Test.Crowded", 4_900_005)] and w.undecided == [], \
                                f"the hit's offset is a match outside the signature's range: {hits}"
                        else:
                            assert hits == [] and w.undecided == [], "under the cap with nothing there: nothing"
                note = yarachild.undecided_note(["Test.Crowded"])
                assert "couldn't decide 1 signature (Test.Crowded)" in note and "1,000,000" in note, note
            finally:
                w.close(kill=True)
            print(f"[{engine.name}] YARA match cap test passed ✓")

        # --- a new yara-x version rebuilds the rules ---------------------------------------------
        state = bigrules.read_state(data)
        state["engine_version"] = "0.0.1"
        bigrules._write_state(data, state)
        upgraded = bigrules.update(data, db, engine)
        assert upgraded.ok and upgraded.rebuilt, upgraded.message
        assert bigrules.read_state(data)["engine_version"] == engine.version

        # The state file carries no paths or names that could leak into a bug report.
        assert str(d) not in json.dumps(bigrules.read_state(data))

for engine in engines:
    check(engine)
print("All big-file rule tests passed ✓")

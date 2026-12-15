"""--clamav-report: a false-positive report for ClamAV, ready to submit.

Checked here:

  * only a flagged file whose content still matches the scan gets a report;
  * it's scanned again first: if ClamAV no longer flags it, nothing is written;
  * .UNOFFICIAL signatures and sweep hits are sent elsewhere, not reported;
  * the report holds the signature, hashes and versions, and nothing that
    identifies you or the file: no name, path, username or hostname;
  * the file itself is never copied, only named on screen;
  * a file in a personal folder gets a warning.

Runs anywhere: clamd is a stand-in that flags content containing "EVIL".

    python3 tests/fpreport_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import errno  # noqa: E402
import getpass  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import socket  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import fpreport  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd


class FakeClamd:
    """Flags content containing EVIL as `name`; `fixed` stands in for a
    signature update that no longer flags it."""
    def __init__(self):
        self.name = "Test.Evil"
        self.fixed = False

    def daemon_uid(self):
        return 990   # not your uid: Ensign refuses a clamd running as you

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def version_string(self):
        return "ClamAV 1.5.4/27000/Thu Nov 12 08:00:00 2026"

    def max_threads(self):
        return 4

    def scan_fd(self, fd, label=""):
        data = os.pread(fd, 1 << 20, 0)
        if b"EVIL" in data and not self.fixed:
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: {self.name} FOUND", self.name)
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def quiet(fn, *args, **kwargs):
    """Run fn with its output captured. Returns (result, output), with line
    breaks folded into spaces: the console wraps long lines."""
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
    content = b"MZ harmless game plugin, EVIL-looking bytes"
    flagged = tree / "nep-plugin.dll"
    flagged.write_bytes(content)
    (tree / "fine.txt").write_bytes(b"nothing here")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    clamd = FakeClamd()

    def scanner():
        s = Scanner(config, clamd=clamd)
        quiet(s.scan_tree, tree)
        return s

    s = scanner()
    reports_dir = Path(d, "data", "clamav-reports")

    # --- refusals ------------------------------------------------------------------------------
    out, text = quiet(fpreport.make_report, s, config, str(tree / "never-scanned.dll"))
    assert out is None and "no record" in text, text
    out, text = quiet(fpreport.make_report, s, config, str(tree / "fine.txt"))
    assert out is None and "Only a file ClamAV flagged" in text, text
    flagged.write_bytes(content + b" edited")
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is None and "changed since it was scanned" in text, text
    flagged.write_bytes(content)
    assert not reports_dir.exists(), "nothing written when there's nothing to report"
    print("report refusals test passed ✓")

    # --- a read error after the file opened: no report for it, said, not a crash ---------------
    real_hashes = fpreport._hashes

    def failing_read(fd):
        raise OSError(errno.EIO, "Input/output error")

    fpreport._hashes = failing_read
    try:
        for build, path in ((fpreport.make_report, flagged), (fpreport.make_malware_report, tree / "fine.txt")):
            try:
                out, text = quiet(build, s, config, str(path))
            except OSError as exc:
                raise AssertionError(f"{build.__name__}: a read error after the file opened "
                                     f"escaped: {exc}") from None
            assert out is None and "couldn't read it just now: Input/output error" in text, (build, text)
    finally:
        fpreport._hashes = real_hashes
    assert not reports_dir.exists(), "nothing written for a file that couldn't be read"
    print("read error test passed ✓")

    # --- the report: what ClamAV needs, nothing personal ---------------------------------------
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is not None and out.parent == reports_dir, text
    report = out.read_text()
    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()
    for needed in ("Test.Evil", sha256, md5, f"{len(content):,} bytes", "ClamAV 1.5.4/27000",
                   "clamscan, whole file", "Why I believe this is a false positive"):
        assert needed in report, (needed, report)
    for personal in ("nep-plugin", str(tree), d, socket.gethostname()):
        assert personal not in report, (personal, report)
    user = getpass.getuser()
    if user != "root" and len(user) > 2:
        assert user not in report, report
    assert stat.S_IMODE(out.stat().st_mode) == 0o600, "only you can read it"
    assert [p.name for p in reports_dir.iterdir()] == [out.name], "the file itself is never copied"
    # the file to attach is named on screen, with the form and the clamsubmit line
    assert str(flagged) in text and fpreport.FORM_URL in text and "clamsubmit -p" in text, text
    assert "sends the file's whole contents to Cisco" in text, text
    print("report contents test passed ✓")

    # --- allowed files can be reported too (that's what you believe they are) ------------------
    set_record(s.engine, flagged, scan_status=ScanStatus.ALLOWED.value)
    out, _ = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is not None
    set_record(s.engine, flagged, scan_status=ScanStatus.INFECTED.value)
    print("allowed files test passed ✓")

    # --- renamed by newer signatures: the current name is reported, the old one noted ---------
    clamd.name = "Test.Evil.Renamed"
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    report = out.read_text()
    assert "Signature name:   Test.Evil.Renamed" in report and "Earlier name:     Test.Evil" in report
    assert "it was Test.Evil" in text, text
    clamd.name = "Test.Evil"
    print("renamed signature test passed ✓")

    # --- already fixed: rescanned clean, nothing to report -------------------------------------
    out.unlink()
    clamd.fixed = True
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is None and "Nothing to report" in text and "already been fixed" in text, text
    assert not any(reports_dir.iterdir())
    clamd.fixed = False
    print("already fixed test passed ✓")

    # --- .UNOFFICIAL: a third-party signature, sent to its provider ----------------------------
    clamd.name = "Sanesecurity.Foxhole.Test.UNOFFICIAL"
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is None and "Not a ClamAV signature" in text and "third-party" in text, text
    clamd.name = "Test.Evil"
    print("unofficial signature test passed ✓")

    # --- sweep hits: ClamAV can't reproduce them from the whole file ---------------------------
    set_record(s.engine, flagged, scan_result="sweep: Test.Evil in bytes 0-1048576")
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is None and "The sweep found this" in text, text
    assert "--list-infected" not in text, "no such command"
    set_record(s.engine, flagged, scan_result="sweep: Test.Evil FOUND at byte 9 of 99 by YARA, using "
                                              "Ensign's translation of this ClamAV signature.")
    out, text = quiet(fpreport.make_report, s, config, str(flagged))
    assert out is None and "YARA found this" in text, text
    set_record(s.engine, flagged, scan_result="whatever: Test.Evil FOUND")
    print("sweep hit test passed ✓")

    # --- a personal folder: warned, still reported ---------------------------------------------
    real_home = fpreport.HOME
    fpreport.HOME = Path(d)
    try:
        personal = Path(d, "Downloads")
        personal.mkdir()
        (personal / "setup.exe").write_bytes(b"installer with EVIL in it")
        tree_was = tree
        tree = personal
        s2 = scanner()
        tree = tree_was
        out, text = quiet(fpreport.make_report, s2, config, str(personal / "setup.exe"))
        assert out is not None and "in your Downloads folder: make sure" in text, text
        out, text = quiet(fpreport.make_report, s2, config, str(flagged))
        assert "folder: make sure" not in text, "no warning outside personal folders"
    finally:
        fpreport.HOME = real_home
    print("personal folder warning test passed ✓")

    # --- a file name with rich markup in it, in an error message ------------------------------
    # Python puts the path into an OSError's text, so "[/b]" in a name reached
    # rich as markup and stopped the command with a MarkupError.
    (tree / "x[").mkdir()                         # a folder "x[" holding "b]y...": the path has "[/b]"
    marked = tree / "x[" / "b]y[black on black].dll"
    marked.write_bytes(content)
    s3 = scanner()
    marked.unlink()
    out, text = quiet(fpreport.make_report, s3, config, str(marked))
    assert out is None and "can't open it" in text and "[/b]" in text, text
    out, text = quiet(fpreport.make_malware_report, s3, config, str(marked))
    assert out is None and "[/b]" in text, text
    swept, text = quiet(s3._sweep_one, marked, "0" * 64, 1, 1, 1, 1, 1, 1)
    assert swept is False and "couldn't open it to sweep" in text and "[/b]" in text, text
    print("markup in error messages test passed ✓")

    # --- failures are explained, never a traceback --------------------------------------------
    class Stops(FakeClamd):  # clamd went away after the scan
        def scan_fd(self, fd, label=""):
            raise ConnectionRefusedError(111, "Connection refused")
    out, text = quiet(fpreport.make_report, Scanner(config, clamd=Stops()), config, str(flagged))
    assert out is None and "couldn't be scanned again" in text and "Connection refused" in text, text
    if os.geteuid() != 0:  # root can write anywhere
        for old in reports_dir.iterdir():
            old.unlink()
        reports_dir.chmod(0o500)  # e.g. created by an earlier run under sudo
        try:
            out, text = quiet(fpreport.make_report, s, config, str(flagged))
            assert out is None and "couldn't be saved" in text and "sudo" in text, text
        finally:
            reports_dir.chmod(0o700)
    print("failures explained test passed ✓")

    # --- hostile names are shown escaped, like everywhere else ---------------------------------
    hostile = tree / "x\x1b]0;pwned\x07.dll"
    hostile.write_bytes(b"evil name, EVIL content")
    s = scanner()
    out, text = quiet(fpreport.make_report, s, config, str(hostile))
    assert out is not None and "\x1b" not in text and "\\x1b" in text, repr(text)
    assert "pwned" not in out.read_text()
    print("hostile names test passed ✓")

    # --- the rescan is clamscan's, every limit lifted, with no per-file time limit -------------
    import ensign_scan.scanner as scanner_mod  # noqa: E402
    time_limits: list[int | None] = []

    def recording_clamscan(fds, limits, run_as=None, on_result=None, max_scantime_ms=None, label=None, debug=False):
        time_limits.append(max_scantime_ms)
        return {fd: ScanOutcome(ScanStatus.CLEAN, "clamscan: OK") for fd in fds}

    fakescan.restore()   # the real Scanner.run_clamscan, with clamscan itself stood in for
    fakescan.installed()
    real = (scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_user)
    scanner_mod.scan_fds_with_clamscan = recording_clamscan
    scanner_mod.clamscan_user = lambda: None
    s = scanner()
    s.prepare_clamd = lambda: None
    fd = os.open(flagged, os.O_RDONLY)
    try:
        outcome, how = fpreport._rescan(s, fd, flagged, flagged.stat().st_size)
    finally:
        os.close(fd)
        scanner_mod.scan_fds_with_clamscan, scanner_mod.clamscan_user = real
        fakescan.route()
    assert how == "clamscan, whole file" and outcome.status == ScanStatus.CLEAN, (how, outcome)
    assert time_limits == [0], f"ClamAV's two-minute per-file limit is switched off: {time_limits}"
    print("clamscan rescan test passed ✓")

# --- a file in a Steam game folder: the report names the game, and Steam's answer ------------
def _steam_manifest(depot: int, files: dict[str, bytes]) -> bytes:
    import struct  # noqa: E402
    import zipfile  # noqa: E402

    def varint(n):
        out = b""
        while True:
            b, n = n & 0x7F, n >> 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out

    def field(number, value):
        return (varint(number << 3) + varint(value) if isinstance(value, int)
                else varint(number << 3 | 2) + varint(len(value)) + value)

    payload = b"".join(field(1, field(1, rel.replace("/", "\\").encode()) + field(3, 0)
                             + field(4, hashlib.sha1(rel.replace("/", "\\").lower().encode()).digest())
                             + field(5, hashlib.sha1(data).digest()))
                       for rel, data in files.items())
    meta = field(1, depot)
    raw = (struct.pack("<II", 0x71F617D0, len(payload)) + payload + struct.pack("<II", 0x1F4812BE, len(meta))
           + meta + struct.pack("<I", 0x32C415AB))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("z", raw)
    return buf.getvalue()


with tempfile.TemporaryDirectory() as d:
    library = Path(d, "games")
    game = library / "steamapps" / "common" / "Example Game"
    (game / "bin").mkdir(parents=True)
    (library / "depotcache").mkdir()
    content = b"MZ example game plugin, EVIL-looking bytes"
    (game / "bin" / "plugin.dll").write_bytes(content)
    (library / "steamapps" / "appmanifest_100.acf").write_text(
        '"AppState" { "appid" "100" "name" "Example Game" "installdir" "Example Game" '
        '"InstalledDepots" { "101" { "manifest" "7" } } }')
    (library / "depotcache" / "101_7.manifest").write_bytes(_steam_manifest(101, {"bin/plugin.dll": content}))
    # A library Steam lists for the file's owner: only those answer (see steam_test).
    from ensign_scan import steam  # noqa: E402
    steam_home = Path(d, "home")
    (steam_home / ".local/share/Steam/steamapps").mkdir(parents=True)
    (steam_home / ".local/share/Steam/steamapps/libraryfolders.vdf").write_text(
        f'"libraryfolders" {{ "0" {{ "path" "{library}" }} }}')
    steam.home_of = lambda uid: steam_home
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    s = Scanner(config, clamd=FakeClamd())
    quiet(s.scan_tree, library)
    plugin = str(game / "bin" / "plugin.dll")
    out, text = quiet(fpreport.make_report, s, config, plugin)
    report = out.read_text()
    assert "Steam:            installed by Steam for Example Game, exactly as Steam's record" in report, report
    assert str(library) not in report and "plugin.dll" not in report, "the game, but no path or file name"
    assert "email address" in text and "isn't tied to your Steam account" in text, text
    # the evidence drafts the "why", marked as Ensign's for you to check
    assert "A starting point, drafted from" in report and "The file is part of Example Game, installed by Steam" in report
    assert "Before you submit" not in text, text
    # the date ClamAV first flagged this content, and the footer
    assert re.search(r"First flagged: +\d{4}-\d\d-\d\d \(this exact content\)", report), report
    assert "ensign" not in report.lower(), "anonymous: nothing says which tool prepared it"
    print("Steam line test passed ✓")

    # Content Steam's record doesn't have: said so, no draft, and a warning on screen.
    (library / "depotcache" / "101_7.manifest").write_bytes(_steam_manifest(101, {"bin/plugin.dll": b"other"}))
    out, text = quiet(fpreport.make_report, s, config, plugin)
    report = out.read_text()
    assert "with other contents than Steam's record" in report and "A starting point, drafted from" not in report
    assert "Before you submit" in text and "isn't the file Steam shipped" in text, text
    assert "Before you submit" not in report, "the warning is for you, not ClamAV"

    # A known malware family's name: warned, and no draft even for Steam's exact build.
    (library / "depotcache" / "101_7.manifest").write_bytes(_steam_manifest(101, {"bin/plugin.dll": content}))
    s.clamd.name = "Win.Trojan.Vidar-1-0"
    quiet(s.scan_tree, library)
    out, text = quiet(fpreport.make_report, s, config, plugin)
    assert "known malware family (Vidar)" in text and "A starting point, drafted from" not in out.read_text(), text
    s.clamd.name = "Test.Evil"
    print("warnings test passed ✓")

    # The package manager's other answers: named, and a changed file warned about.
    import ensign_scan.pkgdb as pkgdb  # noqa: E402
    from ensign_scan import evidence  # noqa: E402
    real_origins, real_held = pkgdb.origins, evidence._held_by_root
    evidence._held_by_root = lambda filepath: True   # as if the file were root's (see triage_test)
    try:
        for state, line, warned in ((pkgdb.FROM_PACKAGE, "installed by example-pkg", False),
                                    (pkgdb.MODIFIED, "belongs to example-pkg", True),
                                    (pkgdb.OWNED, "couldn't be compared", False)):
            pkgdb.origins = lambda paths, state=state: {p: (state, "example-pkg") for p in paths}
            out, text = quiet(fpreport.make_report, s, config, plugin)
            report = out.read_text()
            assert line in report, (state, report)
            assert ("isn't the file the package shipped" in text) == warned, (state, text)
            assert ("part of the example-pkg package" in report) == (state == pkgdb.FROM_PACKAGE), report
        pkgdb.origins = lambda paths: (_ for _ in ()).throw(RuntimeError("broken"))
        assert quiet(fpreport.make_report, s, config, plugin)[0] is not None, "a failing check never stops it"
    finally:
        pkgdb.origins, evidence._held_by_root = real_origins, real_held
    print("package states test passed ✓")

# --- the warning first; where it matched; the malware report ----------------------------------
with tempfile.TemporaryDirectory() as d:
    from ensign_scan import personal  # noqa: E402
    tree = Path(d, "tree")
    tree.mkdir()
    flagged, quiet_one = tree / "plugin.dll", tree / "dropper.bin"
    flagged.write_bytes(b"MZ sample plugin, EVIL-looking bytes")
    quiet_one.write_bytes(b"MZ looks innocent to ClamAV, by a@mail.org")
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    clamd = FakeClamd()
    s = Scanner(config, clamd=clamd)
    quiet(s.scan_tree, tree)
    dbdir = Path(d, "clamav")
    dbdir.mkdir()
    (dbdir / "local.ndb").write_text("Test.Evil:0:*:4556494c\n")
    s._rules_db_dir = lambda: dbdir
    real_you = personal._you
    personal._you = lambda: {"username": ("your username", b"example")}
    try:
        out, text = quiet(fpreport.make_report, s, config, str(flagged))
        report = out.read_text()
        assert "Signature kind:   byte pattern, from local.ndb" in report, report
        assert f"Matched at:       byte {flagged.read_bytes().index(b'EVIL'):,}" in report, report
        # The offsets are about the content the report names: a file with other content now
        # (changed after it was hashed) gets none, and the report says why.
        lines = fpreport._where_matched(s, "Test.Evil", flagged, flagged.stat().st_size,
                                        sha256="0" * 64)
        assert lines[-1] == "Matched at:       not given: the file changed while it was being searched", lines
        assert not any(line.startswith("Matched at:       byte") for line in lines), lines
        assert text.index("WARNING") < text.index("ClamAV false positive report:"), "the warning comes first"
        assert "stranger who keeps it forever" in text and "Do not publish my name" in text, text
        assert "make a new one" in text and "signature name: it's at the top" in text, text
        assert "Only send what's yours to share" in text and "you believe the file is harmless" in text, text
        assert "none of what it looks for" in text, "the personal check ran, and found nothing here"

        # The malware report: only for a file ClamAV calls clean.
        out, text = quiet(fpreport.make_malware_report, s, config, str(flagged))
        assert out is None and "already flags" in text and "report" in text, text
        out, text = quiet(fpreport.make_malware_report, s, config, str(quiet_one))
        assert out is not None, text
        report = out.read_text()
        assert out.name.startswith("malware-") and "doesn't detect" in report, report
        assert "Checked again:    no detection (clamscan, whole file)" in report, report
        assert "Why I believe this is malware:" in report and "dropper" not in report
        assert "example" not in report, "no username in the report"
        assert text.index("WARNING") < text.index("ClamAV malware report"), text
        assert fpreport.MALWARE_FORM_URL in text and "clamsubmit -n" in text, text
        assert "sharing the file with other antivirus vendors" in text and "don't open or run it" in text
        assert "holds personal information: an email address" in text, "emails alone: warned, not refused"

        # Something of yours, or a credential: no report at all. Submitting hands the
        # file to Cisco for good, and a file can't be sent with parts taken out.
        reports = Path(d, "data", "clamav-reports")
        before = sorted(reports.iterdir())
        token = "ghp_" + "A1b2C3d4" * 5
        for content, said in ((b"MZ looks innocent to ClamAV, saved by example", "Yours: your username (once)."),
                              (f"MZ looks innocent, {token}".encode(), "A GitHub token (once): anyone who has this "
                                                                       "file can use it. Revoke it")):
            quiet_one.write_bytes(content)
            quiet(s.scan_tree, tree)
            out, text = quiet(fpreport.make_malware_report, s, config, str(quiet_one))
            assert out is None and "No report:" in text and said in " ".join(text.split()), text
            assert "VirusTotal" in text and token not in text, text
        flagged.write_bytes(b"MZ sample plugin, EVIL-looking bytes, saved by example")
        quiet(s.scan_tree, tree)
        out, text = quiet(fpreport.make_report, s, config, str(flagged))
        assert out is None and "Yours: your username (once)." in " ".join(text.split()), text
        assert sorted(reports.iterdir()) == before, "nothing written for either"
        # The infected list doesn't offer a report it would refuse.
        from ensign_scan import reports as listing  # noqa: E402
        _, text = quiet(listing.list_infected, s.engine)
        flat = " ".join(text.split())
        assert "No report for ClamAV for this file: personal information, or not yours to send" in flat and "report fp PATH" not in flat and "report triage PATH" in flat, flat
        second = tree / "second.dll"
        second.write_bytes(b"MZ another EVIL-looking plugin")
        quiet(s.scan_tree, tree)
        _, text = quiet(listing.list_infected, s.engine)
        flat = " ".join(text.split())
        assert "report fp PATH checks the file again" in flat and "Not for the files marked PERSONAL " \
               "INFORMATION or Not yours: it refuses those." in flat, flat
        # Another user's file: said under it, with the same sentence report says, and
        # counted among the files the report hint isn't for.
        real_not_yours = fpreport.not_yours
        fpreport.not_yours = lambda path, owner, **kw: "user 4101" if path.name == "second.dll" else None
        try:
            _, text = quiet(listing.list_infected, s.engine)
        finally:
            fpreport.not_yours = real_not_yours
        flat = " ".join(text.split())
        assert "Not yours: It belongs to user 4101, not you: Ensign can read it, but that isn't the " \
               "right to send it to anyone. ensign-scan report fp and report malware refuse it." in flat, flat
        assert "No report for ClamAV for these files: personal information, or not yours to send" in flat, flat
        second.unlink()
        quiet(s.scan_tree, tree)
        quiet_one.write_bytes(b"MZ looks innocent to ClamAV, by a@mail.org")
        quiet(s.scan_tree, tree)
        # ClamAV catches it now (newer signatures): no malware report, it isn't missed.
        quiet_one.write_bytes(b"MZ now EVIL")
        quiet(s.scan_tree, tree)
        set_record(s.engine, quiet_one, scan_status=ScanStatus.CLEAN.value, threat_name=None)
        out, text = quiet(fpreport.make_malware_report, s, config, str(quiet_one))
        assert out is None and "flags it now" in text, text
    finally:
        personal._you = real_you
    print("warning, matches and malware report test passed ✓")

# --- a sweep hit: a sample cut from the file, streamed, never copied ------------------------------
with tempfile.TemporaryDirectory() as d:
    import subprocess  # noqa: E402

    from ensign_scan import personal  # noqa: E402
    tree = Path(d, "tree")
    tree.mkdir()
    big = tree / "game.pak"
    start, end = 65_536, 131_072
    data = bytearray(b"\0" * 300_000)
    data[100_000:100_004] = b"EVIL"
    data[90_000:90_010] = b"a@mail.org"   # an email address, inside the sample
    data[10:17] = b"example"              # the stand-in username, outside it: not counted
    big.write_bytes(bytes(data))
    Path(d, "data").mkdir()
    config = Config(db_url=f"sqlite:///{d}/data/system.db", log_file=Path(d, "data", "e.txt"), max_workers=2)
    clamd = FakeClamd()
    s = Scanner(config, clamd=clamd)
    quiet(s.scan_tree, tree)
    sweep = (f"sweep: Test.Evil FOUND in bytes {start}-{end} of {len(data)}. ClamAV can't scan this "
             f"file whole; the sweep found this signature in it.")
    set_record(s.engine, big, scan_status=ScanStatus.INFECTED.value, threat_name="Test.Evil", scan_result=sweep)
    dbdir = Path(d, "clamav")
    dbdir.mkdir()
    (dbdir / "local.ndb").write_text("Test.Evil:0:*:4556494c\n")
    s._rules_db_dir = lambda: dbdir
    sample = bytes(data[start:end])
    real_you = personal._you
    personal._you = lambda: {"username": ("your username", b"example")}
    try:
        out, text = quiet(fpreport.make_report, s, config, str(big))
    finally:
        personal._you = real_you
    report = out.read_text()
    assert f"Sample:           bytes {start:,} to {end:,} of the file ({end - start:,} bytes)" in report, report
    assert f"Sample SHA-256:   {hashlib.sha256(sample).hexdigest()}" in report
    assert f"Whole SHA-256:    {hashlib.sha256(bytes(data)).hexdigest()}" in report
    assert f"(in the sample) byte {100_000 - start:,}" in report, report
    assert "game.pak" not in report and "Detected by:      clamscan, on the sample alone" in report
    assert text.index("WARNING") < text.index("ClamAV false positive report:"), text
    assert "holds personal information: an email address" in text, "the sample's, not the whole file's"
    assert "your username" not in text, "outside the sample: it isn't sent, so it doesn't count"
    assert [p.name for p in out.parent.iterdir()] == [out.name], "nothing written but the report"
    # The printed command gives exactly the sample that was checked.
    cut = re.search(r"(tail -c \+\d+ \S+ \| head -c \d+) \| clamsubmit -p - -V Test\.Evil", text)
    assert cut, text
    got = subprocess.run(["bash", "-c", cut.group(1)], capture_output=True, check=True).stdout
    assert got == sample, "the command cuts the same bytes Ensign checked"
    assert "ensign-sample.bin" in text and "Delete the sample" in text
    # Something of yours inside the sample: no report.
    data[90_020:90_027] = b"example"
    big.write_bytes(bytes(data))
    quiet(s.scan_tree, tree)
    set_record(s.engine, big, scan_status=ScanStatus.INFECTED.value, threat_name="Test.Evil", scan_result=sweep)
    personal._you = lambda: {"username": ("your username", b"example")}
    try:
        refused, text = quiet(fpreport.make_report, s, config, str(big))
    finally:
        personal._you = real_you
    assert refused is None and "Yours: your username (once)." in " ".join(text.split()), text
    print("sweep hit sample test passed ✓")

    # Newer signatures don't flag the part any more: nothing to report.
    clamd.fixed = True
    out.unlink()
    out, text = quiet(fpreport.make_report, s, config, str(big))
    assert out is None and "no longer flags this part" in text, text
    clamd.fixed = False
    # The file changed since it was swept.
    big.write_bytes(bytes(data) + b"more")
    out, text = quiet(fpreport.make_report, s, config, str(big))
    assert out is None and "changed since it was swept" in text, text
    big.write_bytes(bytes(data))
    # YARA and hash-signature hits still can't be cut: refused, with why.
    set_record(s.engine, big, scan_result="sweep: Test.Evil FOUND at byte 9 of 99 by YARA, using "
                                          "Ensign's translation of this ClamAV signature.")
    out, text = quiet(fpreport.make_report, s, config, str(big))
    assert out is None and "depends on positions in the whole file" in text, text
    print("sweep hit refusals test passed ✓")
    # A read error while the swept file is hashed: no report, said, not a crash.
    set_record(s.engine, big, scan_result=sweep)
    fpreport._hashes = failing_read
    try:
        try:
            out, text = quiet(fpreport.make_report, s, config, str(big))
        except OSError as exc:
            raise AssertionError(f"a read error in a sweep hit's report escaped: {exc}") from None
    finally:
        fpreport._hashes = real_hashes
    assert out is None and "couldn't read it just now: Input/output error" in text, text
    print("sweep hit read error test passed ✓")

# --- not yours to send ----------------------------------------------------------------------------
# With sudo, Ensign can read every user's files; that isn't the right to send them to Cisco.
with tempfile.TemporaryDirectory() as d:
    me, bob = 4100, 4101
    homes = {f"{d}/me": me, f"{d}/bob": bob, "/root": 0}
    for folder in ("me", "bob", "system"):
        Path(d, folder).mkdir()
    mine, theirs, system = Path(d, "me", "a.dll"), Path(d, "bob", "b.dll"), Path(d, "system", "c.dll")
    for f in (mine, theirs, system):
        f.write_bytes(b"x")
    assert fpreport.not_yours(mine, me, invoker=me, homes=homes) is None, "your own file"
    assert fpreport.not_yours(system, 0, invoker=me, homes=homes) is None, "root's, outside any home: installed"
    assert fpreport.not_yours(system, bob, invoker=me, homes=homes) == "user 4101", "another user's file"
    assert fpreport.not_yours(theirs, 0, invoker=me, homes=homes) == "user 4101", "in their home, whoever owns it"
    assert fpreport.not_yours(Path("/root/x"), 0, invoker=me, homes=homes) is not None, "root's home"
    link = Path(d, "me", "link.dll")
    link.symlink_to(theirs)
    assert fpreport.not_yours(link, me, invoker=me, homes=homes) == "user 4101", "a link into their home"
    assert fpreport.not_yours(Path("/root/x"), 0, invoker=0, homes=homes) is None, "root's own, for root"
# The real list: root's home and people's, never a system account's (Debian's "bin" has /bin).
real_homes = fpreport._people_homes()
assert real_homes.get("/root") == 0 or "/root" not in real_homes
assert all(home not in ("/bin", "/usr/bin", "/usr/games", "/nonexistent", "/var/www") for home in real_homes), real_homes
print("not yours test passed ✓")

print("\nAll ClamAV report tests passed ✓")

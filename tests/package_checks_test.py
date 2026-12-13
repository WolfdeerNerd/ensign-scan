"""Files a scan saw change, checked against the package manager.
Run: python3 tests/package_checks_test.py   (as your normal user)

Each file whose content changed goes on a list (saved with its record). At
the end of the run the package manager is asked about the whole list:

- differs from what its package installed: a `package-modified` line
  (package, the difference, the new content), and again for other content;
- matches its package after a package-modified line: `package-restored`;
- matches with no earlier line (an ordinary update), or no package owns
  it: nothing.

Only "checked and unchanged" counts as matching. Anything else (couldn't
be compared, no answer, an error) leaves the file on the list, tried again
next run, and counted with the reason. Without a package manager nothing
goes on the list, and the scan says why.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))
_sys_path.path.insert(0, str(ROOT / "tests"))

import contextlib  # noqa: E402
import io  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

import fakescan  # noqa: E402
from ensign_scan import cli, evidence, history, pkgdb  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.models import FileRecord, History, ScanStatus  # noqa: E402
from ensign_scan.pkgdb.base import Backend, FileMismatch, VerifyResult  # noqa: E402
from ensign_scan.pkgdb.none import NoneBackend  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402

try:
    from ensign_scan import pkgcheck
except ImportError:
    raise AssertionError("there's no package check of changed files: a modified package file "
                         "put back by a reinstall leaves no record") from None

fakescan.route()
evidence._held_by_root = lambda path: True   # test files can't belong to root


class FakeClamd:
    def daemon_uid(self):
        return 990

    def supports_fildes(self):
        return True

    def signature_version(self):
        return 27000

    def max_threads(self):
        return 2

    def scan_fd(self, fd, label=""):
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


class FakePackages(Backend):
    """pkg-a owns everything under tree/usr; `differs` says how a file
    differs from it (reason, is_config, unverified)."""
    name = label = "fake"

    def __init__(self):
        self.differs: dict[str, tuple[str, bool, bool]] = {}
        self.asked: list[list[str]] = []
        self.fail: Exception | None = None
        self.error: str | None = None

    def owners(self, paths):
        self.asked.append(list(paths))
        if self.fail:
            raise self.fail
        return {p: ("pkg-a" if "/usr/" in p else None) for p in paths}

    def verify_packages(self, packages):
        found = [FileMismatch("pkg-a", p, reason, is_config=config, unverified=unverified)
                 for p, (reason, config, unverified) in self.differs.items()]
        return VerifyResult(found, len(found), error=self.error, parsed_line_count=len(found))


packages = FakePackages()
pkgdb._active = packages

work = Path(tempfile.mkdtemp())
tree, data = work / "tree", work / "data"
(tree / "usr" / "bin").mkdir(parents=True)
(tree / "home").mkdir()
data.mkdir()
cfg = work / "config.toml"
cfg.write_text(f'data_dir = "{data}"\nscan_targets = ["{tree}"]\n')
config = Config.load(cfg)


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


def scan() -> tuple[Scanner, str]:
    """A scan, then the end-of-run package check and its section."""
    s = Scanner(config, clamd=FakeClamd())
    quiet(s.scan_tree, tree)
    _, out = quiet(cli._package_checks, s.engine)
    return s, " ".join(out.split())


def lines(engine, path: Path | None = None) -> list[History]:
    with Session(engine) as session:
        q = session.query(History).filter(History.event.in_(("package-modified", "package-restored")))
        if path is not None:
            q = q.filter(History.path == str(path))
        rows = q.order_by(History.id).all()
        session.expunge_all()
        return rows


def listed(engine) -> list[str]:
    with Session(engine) as session:
        return sorted(p for (p,) in session.query(pkgcheck.PackageCheck.path))


tool, conf, notes = tree / "usr" / "bin" / "tool", tree / "usr" / "fstab", tree / "home" / "notes.txt"
for f in (tool, conf, notes):
    f.write_bytes(f"original {f.name}".encode())
engine, _ = scan()
engine = engine.engine
assert listed(engine) == [], "new files aren't on the list (that's a later change)"

# --- 1. An ordinary update: matches its package, nothing recorded -------------
tool.write_bytes(b"version 2, as the package ships it")
_, out = scan()
assert lines(engine) == [] and listed(engine) == [], (lines(engine), listed(engine))
assert [str(tool)] in packages.asked, packages.asked

# --- 2. Differs from its package: a package-modified line, and a section -------
tool.write_bytes(b"tampered")
packages.differs = {str(tool): ("Checksum mismatch", False, False)}
_, out = scan()
rows = lines(engine, tool)
assert [r.event for r in rows] == ["package-modified"], [r.event for r in rows]
assert "pkg-a" in rows[0].detail and "Checksum mismatch" in rows[0].detail, rows[0].detail
with Session(engine) as session:
    stored = session.query(FileRecord.file_hash).filter(FileRecord.filepath == str(tool)).scalar()
assert rows[0].content_hash == stored and stored, (rows[0].content_hash, stored)
assert listed(engine) == []
assert "Package Files Changed" in out and str(tool) in out and "Checksum mismatch" in out, out

# --- 3. Modified again, to other content: another line -----------------------
tool.write_bytes(b"tampered twice")
_, out = scan()
assert [r.event for r in lines(engine, tool)] == ["package-modified"] * 2

# --- 4. Put back: package-restored; a later ordinary update: nothing -----------
tool.write_bytes(b"version 2, as the package ships it")
packages.differs = {}
_, out = scan()
assert [r.event for r in lines(engine, tool)][-1] == "package-restored", [r.event for r in lines(engine, tool)]
assert "put back" in out.lower() and str(tool) in out, out
tool.write_bytes(b"version 3, as the package ships it")
scan()
assert len(lines(engine, tool)) == 3, [r.event for r in lines(engine, tool)]

# --- 5. A packaged config file: recorded, marked as config ---------------------
conf.write_bytes(b"edited by hand")
packages.differs = {str(conf): ("SHA256 checksum mismatch", True, False)}
_, out = scan()
row = lines(engine, conf)[-1]
assert row.event == "package-modified" and "config" in row.detail.lower(), row.detail

# --- 6. A file no package owns: nothing, off the list --------------------------
notes.write_bytes(b"my notes, edited")
scan()
assert lines(engine, notes) == [] and listed(engine) == []

# --- 7. Owned but couldn't be compared: kept, counted, tried again -------------
tool.write_bytes(b"version 4")
packages.differs = {str(tool): ("Permission denied", False, True)}
before = len(lines(engine, tool))
_, out = scan()
assert len(lines(engine, tool)) == before and listed(engine) == [str(tool)], listed(engine)
assert "couldn't be checked" in out and "1" in out, out
packages.differs = {str(tool): ("Checksum mismatch", False, False)}
scan()
assert lines(engine, tool)[-1].event == "package-modified" and listed(engine) == []

# --- 8. The package manager fails: nothing written, kept, said ----------------
tool.write_bytes(b"version 5")
packages.fail = OSError("pacman: database is locked")
s, out = scan()
packages.fail = None
assert listed(engine) == [str(tool)], listed(engine)
assert "couldn't be checked" in out and "database is locked" in out, out

# --- 9. A verify that didn't finish: owned, not verified, kept -----------------
packages.error = "timed out after 600s"
packages.differs = {}
_, out = scan()
assert listed(engine) == [str(tool)] and lines(engine, tool)[-1].event == "package-modified", listed(engine)
packages.error = None

# --- 10. Content changed again before the check: no answer about it, kept ------
real = pkgcheck._answers


def changed_meanwhile(paths):
    tool.write_bytes(b"swapped after the scan read it")
    return real(paths)


pkgcheck._answers = changed_meanwhile
packages.differs = {}
quiet(pkgcheck.run, engine)
pkgcheck._answers = real
assert listed(engine) == [str(tool)] and lines(engine, tool)[-1].event == "package-modified", \
    "an answer about earlier content was taken for the content now there"

# --- 11. Gone before it could be checked: off the list, counted ----------------
tool.unlink()
result, _ = quiet(pkgcheck.run, engine)
assert listed(engine) == [] and result.gone == 1, (listed(engine), result.gone)
_, out = quiet(cli._package_section, result)
assert "gone" in out.lower(), out

# --- 11b. In a folder that can't be entered: not gone, kept and counted ---------
locked = tree / "usr" / "locked"
locked.mkdir()
inner = locked / "lib.so"
inner.write_bytes(b"v1")
scan()
inner.write_bytes(b"v2")
s = Scanner(config, clamd=FakeClamd())
quiet(s.scan_tree, tree)
locked.chmod(0)
try:
    result, _ = quiet(pkgcheck.run, engine)
finally:
    locked.chmod(0o755)
assert result.gone == 0 and listed(engine) == [str(inner)], \
    f"a file in a folder that can't be entered was taken as gone: gone={result.gone}, list={listed(engine)}"
assert sum(result.unchecked.values()) == 1, result.unchecked
quiet(pkgcheck.run, engine)
assert listed(engine) == [], listed(engine)

# --- 12. Not verdicts: a package line makes nothing "ever flagged" -------------
with Session(engine) as session:
    assert not history.ever_flagged(session, str(conf))
assert "package-modified" in history.EVENTS and "package-restored" in history.EVENTS

# --- 13. Saved with the file's record, or not at all ---------------------------
conf.write_bytes(b"edited again")
real_queue = pkgcheck.queue


def broken(*args, **kwargs):
    raise RuntimeError("the list can't be written")


pkgcheck.queue = broken
s, out = scan()
pkgcheck.queue = real_queue
assert [u.path for u in s.unsaved] == [str(conf)] or str(conf) in {str(u.path) for u in s.unsaved}, s.unsaved
with Session(engine) as session:
    kept = session.query(FileRecord.file_hash).filter(FileRecord.filepath == str(conf)).scalar()
assert kept == lines(engine, conf)[-1].content_hash, "the record moved on without the list"

# --- 14. No package manager: nothing on the list, and the scan says why --------
pkgdb._active = NoneBackend('package_verification = "off"')
conf.write_bytes(b"edited a third time")
_, out = scan()
assert listed(engine) == [], listed(engine)
assert "package_verification" in out and "aren't available" in out, out
pkgdb._active = packages

print("All package check tests passed ✓")

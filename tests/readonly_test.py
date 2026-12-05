"""--read-only: a run that changes nothing.

Checked here, by running the real command and comparing every file in the
data and config folders (content and modification time) before and after:

  * every command --read-only allows runs and changes nothing; the only
    files allowed to appear are SQLite's own side files (-wal, -shm),
    which any reader of a WAL database makes and which hold no data;
  * every command that writes is refused up front (exit code 2), before
    anything is touched: not even the side files or a lock file appear;
  * with no database yet, or one an older Ensign made, it's refused rather
    than created or upgraded;
  * no starter config, logs folder or legacy-folder move;
  * the engine itself refuses writes: SQLite opens the file read-only.

    python3 tests/readonly_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import sqlite3  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.exc import OperationalError  # noqa: E402

from ensign_scan import cli  # noqa: E402
from ensign_scan.clamd import ScanOutcome  # noqa: E402
from ensign_scan.config import Config  # noqa: E402
from ensign_scan.db import ReadOnlyRefused  # noqa: E402
from ensign_scan.models import ScanStatus  # noqa: E402
from ensign_scan.scanner import Scanner  # noqa: E402
import fakescan  # noqa: E402

fakescan.route()  # clamscan's verdicts come from each scanner's fake clamd

SIDE_FILES = ("-wal", "-shm")


class FakeClamd:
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
        if b"EVIL" in os.pread(fd, 1 << 20, 0):
            return ScanOutcome(ScanStatus.INFECTED, f"{label}: Test.Evil FOUND", "Test.Evil")
        return ScanOutcome(ScanStatus.CLEAN, f"{label}: OK")


def snapshot(*folders: Path) -> dict[str, tuple[str, int]]:
    """Every file under the folders: path -> (sha256, mtime_ns)."""
    seen = {}
    for folder in folders:
        if not folder.exists():
            continue
        for p in sorted(folder.rglob("*")):
            if p.is_file():
                seen[str(p)] = (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
    return seen


def changes(before: dict, after: dict, allow_side_files: bool) -> list[str]:
    out = []
    for path in sorted(set(before) | set(after)):
        if allow_side_files and path.endswith(SIDE_FILES):
            continue
        if before.get(path) != after.get(path):
            out.append(f"{path}: {'new' if path not in before else 'gone' if path not in after else 'changed'}")
    return out


def run(home: Path, *argv: str, config: Path | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
           "XDG_DATA_HOME": str(home / ".local" / "share")}
    env.pop("ENSIGN_CONFIG", None)
    if config is not None:
        env["ENSIGN_CONFIG"] = str(config)
    return subprocess.run([_sys_path.executable, str(ROOT / "main.py"), *argv], capture_output=True,
                          text=True, env=env, timeout=300)


with tempfile.TemporaryDirectory() as d:
    home = Path(d, "home")
    data = Path(d, "data")
    tree = Path(d, "tree")
    for folder in (home, data, tree):
        folder.mkdir()
    (tree / "plugin.dll").write_bytes(b"MZ sample, EVIL-looking bytes")
    (tree / "notes.txt").write_bytes(b"nothing here")
    cfg = Path(d, "config.toml")
    # package_verification = "off": the read-only path is what's tested here, not the
    # package manager. A full verify of a CI runner's packages takes over five minutes.
    cfg.write_text(f'data_dir = "{data}"\nclamd_socket = "{d}/no-clamd.sock"\n'
                   f'package_verification = "off"\n')
    config = Config.load(cfg)
    s = Scanner(config, clamd=FakeClamd())
    with contextlib.redirect_stdout(io.StringIO()):
        s.scan_tree(tree)
    s.engine.dispose()   # closed, as after a run: SQLite folds its side files back in

    # --- the engine itself refuses writes ------------------------------------------------------
    ro = Scanner(config, clamd=FakeClamd(), read_only=True)
    with ro.engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT count(*) FROM files").scalar() == 2
    try:
        with ro.engine.begin() as conn:
            conn.exec_driver_sql("UPDATE files SET scan_status = 'clean'")
    except OperationalError as exc:
        assert "readonly" in str(exc), exc
    else:
        raise AssertionError("a write went through a read-only engine")
    ro.engine.dispose()
    print("read-only engine test passed ✓")

    # --- what --read-only allows: runs, and changes nothing ---------------------------------------
    flagged = str(tree / "plugin.dll")
    allowed = [
        (["triage", flagged, "--read-only"], (0,)),
        (["triage", flagged, "--json", "--read-only"], (0,)),
        (["triage", str(tree / "never.bin"), "--read-only"], (1,)),
        (["list", "infected", "--read-only"], (0,)),
        (["list", "allowed", "--read-only"], (0,)),
        (["list", "allowed", "--all", "--read-only"], (0,)),
        (["persistence", "--read-only"], (0, 4)),
        (["verify-packages", "--read-only"], (0,)),
        (["suggest-fixes", "--read-only"], (0,)),
        (["diagnostics", "--read-only"], (0,)),
    ]
    for argv, codes in allowed:
        before = snapshot(data, home)
        done = run(home, *argv, config=cfg)
        after = snapshot(data, home)
        assert done.returncode in codes, (argv, done.returncode, done.stdout[-1500:], done.stderr[-1500:])
        assert "--read-only:" not in done.stdout + done.stderr, (argv, done.stdout[-800:])
        changed = changes(before, after, allow_side_files=True)
        assert not changed, f"{argv} changed: {changed}"
        assert not (data / "logs").exists(), f"{argv} made the logs folder"
        assert not (data / "ensign.lock").exists(), f"{argv} made a lock file"
    triaged = run(home, "triage", flagged, "--json", "--read-only", config=cfg)
    assert '"signature": "Test.Evil"' in triaged.stdout, "the read-only run still answers"
    print("allowed commands test passed ✓")

    # --- what it refuses: up front, before anything is touched ----------------------------------
    refused = [
        [], [str(tree)], ["scan", str(tree)], ["report", flagged], ["report", flagged, "--malware"],
        ["report", "fp", flagged], ["report", "malware", flagged], ["report", "triage", flagged],
        ["allow", flagged, "--yes"], ["unallow", flagged], ["allow-folder", str(tree), "--signature", "X", "--yes"],
        ["acknowledge", "--all", "--yes"], ["steam"], ["acknowledge-steam", "--all", "--yes"],
        ["update-rules"], ["purge-missing"], ["rescan-errors"], ["uninstall"], ["protect"], ["unprotect"],
        ["--sweep"], ["--no-scan", str(tree)], ["persistence", "--protected"],
    ]
    for argv in refused:
        before = snapshot(data, home)
        done = run(home, *argv, "--read-only", config=cfg)
        after = snapshot(data, home)
        said = done.stdout + done.stderr
        assert done.returncode == 2 and "--read-only:" in said and "Nothing was changed" in said, \
            (argv, done.returncode, said[-1500:])
        changed = changes(before, after, allow_side_files=False)
        assert not changed, f"{argv} was refused, but changed: {changed}"
    print("refused commands test passed ✓")

    # --- no database yet: refused, and nothing is created -------------------------------------
    empty = Path(d, "empty")
    cfg2 = Path(d, "config2.toml")
    cfg2.write_text(f'data_dir = "{empty}"\nclamd_socket = "{d}/no-clamd.sock"\n')
    done = run(home, "triage", flagged, "--read-only", config=cfg2)
    assert done.returncode == 2 and "no database yet" in done.stdout + done.stderr, done.stdout[-800:]
    assert not empty.exists() or not any(empty.iterdir()), f"made: {list(empty.iterdir())}"
    # Without a config of its own, it doesn't write the starter config either.
    done = run(home, "list", "infected", "--read-only")
    assert done.returncode == 2, (done.returncode, done.stdout[-800:])
    assert not (home / ".config" / "ensign-scan").exists(), "a starter config was written"
    assert not (home / ".local" / "share" / "ensign-scan").exists(), "a data folder was made"
    print("no database test passed ✓")

    # --- a database an older Ensign made: refused, not upgraded -------------------------------
    old = Path(d, "old")
    old.mkdir()
    (old / "system.db").write_bytes((data / "system.db").read_bytes())
    with sqlite3.connect(old / "system.db") as conn:
        conn.execute("ALTER TABLE files DROP COLUMN format_mismatch")
    cfg3 = Path(d, "config3.toml")
    cfg3.write_text(f'data_dir = "{old}"\nclamd_socket = "{d}/no-clamd.sock"\n')
    before = snapshot(old)
    done = run(home, "list", "infected", "--read-only", config=cfg3)
    assert done.returncode == 2 and "older version of Ensign" in done.stdout + done.stderr, done.stdout[-800:]
    assert not changes(before, snapshot(old), allow_side_files=True), "the old database was changed"
    try:
        Scanner(Config.load(cfg3), clamd=FakeClamd(), read_only=True)
    except ReadOnlyRefused:
        pass
    else:
        raise AssertionError("an outdated database was opened read-only, missing a column")
    # Every table and column there, but its one-time data upgrades not run yet:
    # refused too, or records in an older form would be read as current.
    from ensign_scan.db import DATA_VERSION
    (old / "system.db").unlink()
    with sqlite3.connect(data / "system.db") as src, sqlite3.connect(old / "system.db") as dst:
        src.backup(dst)   # the whole database: a copy of the file alone misses what's in its -wal
    for version, why in ((DATA_VERSION - 1, "one-time upgrades"), (DATA_VERSION + 1, "newer version")):
        with sqlite3.connect(old / "system.db") as conn:
            conn.execute(f"PRAGMA user_version = {version}")
        before = snapshot(old)
        done = run(home, "list", "infected", "--read-only", config=cfg3)
        said = " ".join((done.stdout + done.stderr).split())   # rich wraps long lines
        assert done.returncode == 2 and why in said, (version, said[-600:])
        assert not changes(before, snapshot(old), allow_side_files=True), "the database was changed"
    print("outdated database test passed ✓")

# --- the refusal is decided from the arguments alone ----------------------------------------
assert cli._read_only_refusal(cli.parse_args(["triage", "/x", "--read-only"])) is None
assert "report" in cli._read_only_refusal(cli.parse_args(["report", "/x", "--read-only"]))
print("argument check test passed ✓")

# --- under sudo, --read-only doesn't upgrade protected users' decisions ---------------------
# Every sudo run upgrades each protected user's decisions file at the start
# (protect.upgrade_all), which writes to it. A --read-only run mustn't.
from ensign_scan import protect  # noqa: E402

upgrades = []
real_upgrade_all = protect.upgrade_all
protect.upgrade_all = lambda: upgrades.append(1) or []
try:
    cli._upgrade_protected(cli.parse_args(["list", "allowed", "--read-only"]), as_root=True)
    assert not upgrades, "a --read-only run under sudo upgraded protected decisions files"
    cli._upgrade_protected(cli.parse_args(["list", "allowed"]), as_root=True)
    assert upgrades, "a plain sudo run should still upgrade them"
    upgrades.clear()
    cli._upgrade_protected(cli.parse_args(["list", "allowed"]), as_root=False)
    assert not upgrades, "only root can upgrade root's files"
finally:
    protect.upgrade_all = real_upgrade_all
print("sudo upgrade test passed ✓")

print("\nAll read-only tests passed ✓")

"""ensign-scan --uninstall (uninstall.py).

As an ordinary user: everything Ensign made for you goes, after typing
"uninstall"; what isn't only Ensign's stays; your decisions can be saved
first; a run that's going stops it; anything else cancels.

As root (with SUDO_UID set to an ordinary account, as sudo does): root's
folders go too, and your files are deleted as you, never as root. Skipped
when not root.

Never touches your real files: every home and root folder is a temporary
one.

    python3 tests/uninstall_test.py
    sudo python3 tests/uninstall_test.py   # the root part
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import json  # noqa: E402
import os  # noqa: E402
import pwd  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import protect, uninstall  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.models import Allowance, utcnow  # noqa: E402
from ensign_scan.runlock import RunLock  # noqa: E402


def make_home(home: Path) -> None:
    """An Ensign install's files, and a few that aren't Ensign's."""
    (home / ".config" / "ensign-scan").mkdir(parents=True)
    (home / ".config" / "ensign-scan" / "config.toml").write_text('data_dir = "~/elsewhere"\n')
    data = home / ".local" / "share" / "ensign-scan"
    data.mkdir(parents=True)
    (data / "logs").mkdir()
    (data / "logs" / "run.log").write_text("log\n")
    engine = make_engine(f"sqlite:///{data / 'system.db'}")
    with Session(engine) as session:
        session.add(Allowance(file_hash="ab" * 32, threat_name="Test.Evil", engine="clamav",
                              filepath="/home/user/game.dll", allowed_at=utcnow()))
        session.commit()
    engine.dispose()
    elsewhere = home / "elsewhere"   # a data_dir that holds your own things too
    elsewhere.mkdir()
    make_engine(f"sqlite:///{elsewhere / 'system.db'}").dispose()   # Ensign's database
    (elsewhere / "error_logs.txt").write_text("Ensign's\n")
    (elsewhere / "logs").mkdir()
    (elsewhere / "logs" / "ensign-20260101-000000.log").write_text("Ensign's\n")
    (elsewhere / "logs" / "my-notes.log").write_text("yours\n")      # a logs folder you use too
    (elsewhere / "yara").mkdir()
    (elsewhere / "yara" / "my-rule.yar").write_text("rule mine { condition: false }\n")
    (elsewhere / "mine.txt").write_text("not Ensign's\n")
    (elsewhere / "clamav-reports").mkdir()   # empty, and never held Ensign's files: yours
    legacy = home / ".config" / "ensign"   # the old name, but another program's here
    legacy.mkdir()
    (legacy / "notes.txt").write_text("another program\n")
    units = home / ".config" / "systemd" / "user"
    units.mkdir(parents=True)
    (units / "scan.service").write_text("[Service]\nExecStart=/usr/bin/ensign-scan\n")


def run(answer: str, export: bool):
    lines: list[str] = []
    code = uninstall.run(confirm_word=lambda prompt: answer, ask_yes_no=lambda prompt: export,
                         out=lambda text="": lines.append(str(text)))
    return code, "\n".join(lines)


# --- as you (as root, root's folders would be planned too) ------------------------------------
if os.geteuid() != 0:
    real_home = os.environ.get("HOME")
    with tempfile.TemporaryDirectory() as d:
        home = Path(d)
        os.environ["HOME"] = str(home)
        try:
            make_home(home)
            data = home / ".local" / "share" / "ensign-scan"

            # Without a terminal, and with the default prompt: refused.
            lines: list[str] = []
            if not _sys_path.stdin.isatty():
                assert uninstall.run(out=lines.append) == 1 and "no terminal" in lines[0], lines

            # Anything but the word: nothing changes.
            code, text = run("yes", export=False)
            assert code == 0 and "Nothing was changed" in text, text
            assert data.exists()
            assert "scan.service" in text, "a unit that runs Ensign is pointed out"
            assert "notes.txt" not in text and "left alone" in text, text

            # A config named with --config (or $ENSIGN_CONFIG): its data_dir is
            # Ensign's too, and the config file itself is pointed out, not deleted.
            alt = home / "alt.toml"
            (home / "altdata").mkdir()
            make_engine(f"sqlite:///{home / 'altdata' / 'system.db'}").dispose()
            alt.write_text('data_dir = "~/altdata"\n')
            plan = uninstall.user_plan(home, str(alt))
            assert str(home / "altdata") in [i.path for i in plan.items], plan.items
            assert any("alt.toml" in k for k in plan.kept), plan.kept

            # A shared folder whose system.db isn't Ensign's: it, and the files
            # that would sit beside Ensign's database, stay.
            stranger = home / "stranger"
            stranger.mkdir()
            import sqlite3 as _sqlite3  # noqa: E402
            _sqlite3.connect(stranger / "system.db").execute("CREATE TABLE notes (x)").connection.close()
            (stranger / "alert_state.json").write_text("{}")
            plan = uninstall.Plan()
            uninstall._ensigns_names_in(stranger, "test", plan)
            assert not plan.items and any("not an Ensign database" in k for k in plan.kept), plan

            # A run that's going: refused before asking.
            lock = RunLock(data / "ensign.lock")
            lock.acquire()
            try:
                code, text = run(uninstall.CONFIRM_WORD, export=False)
            finally:
                lock.release()
            assert code == 1 and "run is going" in text and data.exists(), text

            # A lock that can't be opened (a `sudo` run's lock is root's, 0600): whether a run is
            # going can't be told, so nothing is deleted. Here: a lock you can't read, and one
            # replaced by a symlink.
            lock_file = data / "ensign.lock"
            lock_file.touch()
            lock_file.chmod(0)
            try:
                code, text = run(uninstall.CONFIRM_WORD, export=False)
            finally:
                lock_file.chmod(0o600)
            assert code == 1 and "couldn't be opened to tell" in text and data.exists(), \
                f"a lock that couldn't be checked was taken as no run going: {text}"
            lock_file.unlink()
            lock_file.symlink_to(home / "nowhere")
            code, text = run(uninstall.CONFIRM_WORD, export=False)
            assert code == 1 and "couldn't be opened to tell" in text and data.exists(), \
                f"a symlinked lock was passed over: {text}"
            lock_file.unlink()
            print("lock that can't be checked test passed ✓")

            # A database that can't be read when the decisions are saved: nothing is deleted.
            # (Spoiled once the plan is made and the word typed, so the export is what meets it.)
            shared_db = home / "elsewhere" / "system.db"
            kept_bytes = shared_db.read_bytes()

            def spoil_then_confirm(prompt):
                shared_db.write_bytes(b"not a database any more" * 100)
                return uninstall.CONFIRM_WORD

            lines = []
            code = uninstall.run(confirm_word=spoil_then_confirm, ask_yes_no=lambda prompt: True,
                                 out=lambda text="": lines.append(str(text)))
            text = "\n".join(lines)
            shared_db.write_bytes(kept_bytes)
            assert code == 1 and "nothing was deleted" in text, \
                f"a database whose decisions couldn't be read was deleted anyway: {text}"
            assert "Saved your decisions" not in text and str(shared_db) in text, text
            assert data.exists() and shared_db.exists(), "nothing deleted"
            assert not list(home.glob("ensign-scan-decisions-*.json")), "no partial export left"
            print("unreadable database at export test passed ✓")

            code, text = run(uninstall.CONFIRM_WORD, export=True)
            assert code == 0, text
            assert not (home / ".config" / "ensign-scan").exists() and not data.exists()
            assert not (home / "elsewhere" / "error_logs.txt").exists()
            assert not (home / "elsewhere" / "system.db").exists()
            assert not (home / "elsewhere" / "logs" / "ensign-20260101-000000.log").exists()
            assert (home / "elsewhere" / "mine.txt").exists(), "only Ensign's files in a shared folder"
            assert (home / "elsewhere" / "logs" / "my-notes.log").exists(), \
                "a logs folder in a shared folder is never deleted by its name"
            assert (home / "elsewhere" / "yara" / "my-rule.yar").exists(), "your own YARA rule stays"
            assert (home / "elsewhere" / "clamav-reports").is_dir(), \
                "an empty folder that held nothing of Ensign's stays"
            assert (home / ".config" / "ensign" / "notes.txt").exists(), "another program's folder stays"
            assert (home / ".config" / "systemd" / "user" / "scan.service").exists(), "yours to remove"
            saved = list(home.glob("ensign-scan-decisions-*.json"))
            assert len(saved) == 1, saved
            assert oct(saved[0].stat().st_mode & 0o777) == "0o600"
            body = json.loads(saved[0].read_text())
            rows = next(iter(body["databases"].values()))["allowances"]
            assert rows[0]["threat_name"] == "Test.Evil" and rows[0]["engine"] == "clamav", rows
            assert "To remove the program itself" in text and "ClamAV isn't part of Ensign" in text, text
            print("uninstall as you test passed ✓")
        finally:
            if real_home is not None:
                os.environ["HOME"] = real_home

# --- the export under sudo never carries another user's decisions -------------------------------
users = protect.DATA_ROOT / "users"
root_dbs = [str(protect.DATA_ROOT / "system.db"), str(users / "1000" / "decisions.db"),
            str(users / "1001" / "decisions.db")]
assert uninstall._exportable(root_dbs, 1000) == root_dbs[:2], "only root's own and yours"
assert uninstall._exportable(root_dbs, None) == root_dbs[:1]

# --- a data_dir Ensign would refuse is no place Ensign kept data -------------------------------
with tempfile.TemporaryDirectory() as d:
    bad = Path(d, "c.toml")
    for value, expect in (('"data"', None), ('"./data"', None), ('""', None), ("3", None),
                          ('"/srv/ensign"', Path("/srv/ensign"))):
        bad.write_text(f"data_dir = {value}\n")
        assert uninstall._data_dir_setting(bad) == expect, (value, uninstall._data_dir_setting(bad))

# --- Ensign's folder as a link: pointed out, nothing behind it deleted -------------------------
with tempfile.TemporaryDirectory() as d:
    home = Path(d, "home")
    real = Path(d, "elsewhere-data")
    real.mkdir()
    (home / ".local" / "share").mkdir(parents=True)
    os.symlink(real, home / ".local" / "share" / "ensign-scan")
    plan = uninstall.user_plan(home)
    assert not plan.items and any("a link" in k for k in plan.kept), plan
print("export, data_dir and link checks passed ✓")

# --- deleting: a lock that's become a symlink since the plan isn't passed over ------------------
with tempfile.TemporaryDirectory() as d:
    folder = Path(d, "data")
    folder.mkdir()
    (folder / "system.db").write_bytes(b"x")
    (folder / "ensign.lock").symlink_to(Path(d, "nowhere"))
    failed = uninstall.delete([uninstall.Item(path=str(folder), what="test")])
    assert failed and folder.exists() and (folder / "system.db").exists(), \
        f"a folder whose run lock couldn't be taken was deleted: {failed}"
print("delete with a symlinked lock test passed ✓")

# --- what couldn't be checked for schedules is said, never left out (and never waited on) -----------
import signal  # noqa: E402

def _hung(signum, frame):
    raise AssertionError("listing schedules waited on a FIFO")

with tempfile.TemporaryDirectory() as d:
    units = Path(d, "units")
    units.mkdir()
    (units / "scan.service").write_text("[Service]\nExecStart=/usr/bin/ensign-scan\n")
    os.mkfifo(units / "fifo.service")   # in a unit's place: reading it would wait forever
    blocked = Path(d, "blocked")
    blocked.mkdir()
    blocked.chmod(0)
    plan = uninstall.Plan()
    signal.signal(signal.SIGALRM, _hung)
    signal.alarm(10)
    try:
        uninstall._schedules([units, blocked], plan)
    finally:
        signal.alarm(0)
        blocked.chmod(0o700)
    assert plan.schedules == [str(units / "scan.service")], plan.schedules
    assert any("fifo.service" in u for u in getattr(plan, "unchecked", [])), "not said: " + str(plan)
    if os.geteuid() != 0:   # root lists anything
        assert any(str(blocked) in u for u in getattr(plan, "unchecked", [])), "not said: " + str(plan)

    from ensign_scan import trust as _trust
    real = _trust.system_command
    _trust.system_command = lambda name: (None, f"the '{name}' command isn't in the system's folders")
    try:
        uninstall._crontab(plan, "your")
    finally:
        _trust.system_command = real
    assert any("crontab" in u and "isn't in the system's folders" in u
               for u in getattr(plan, "unchecked", [])), "not said: " + str(plan)
print("schedules not checked test passed ✓")

# --- with sudo -----------------------------------------------------------------------------------
# --- "Remove them too with: sudo ensign-scan uninstall" names a copy sudo finds ---
# sudo looks only in the system's folders; with no ensign-scan there, the
# hint has to say so, and how to get a copy only root can change.
if os.geteuid() != 0:
    from ensign_scan import trust  # noqa: E402
    real_home = os.environ.get("HOME")
    saved = trust.SYSTEM_PATH, protect.CONFIG_ROOT, protect.DATA_ROOT
    with tempfile.TemporaryDirectory() as d:
        home = Path(d) / "home"
        home.mkdir()
        os.environ["HOME"] = str(home)
        make_home(home)
        (Path(d) / "etc-ensign-scan").mkdir()   # root's files are there
        trust.SYSTEM_PATH = str(Path(d) / "empty-bin")
        protect.CONFIG_ROOT, protect.DATA_ROOT = Path(d) / "etc-ensign-scan", Path(d) / "var-lib-ensign-scan"
        try:
            code, text = run("no", export=False)
        finally:
            trust.SYSTEM_PATH, protect.CONFIG_ROOT, protect.DATA_ROOT = saved
            if real_home is None:
                os.environ.pop("HOME", None)
            else:
                os.environ["HOME"] = real_home
    said = " ".join(text.split())
    assert "Remove them too with: sudo ensign-scan uninstall" in said, said
    assert "sudo pipx install --global ensign-scan" in said, \
        f"no ensign-scan in sudo's folders, yet the hint is only 'sudo ensign-scan': {said}"
    print("uninstall sudo hint test passed ✓")


if os.geteuid() != 0:
    print("\nAll uninstall tests passed ✓ (the root part is skipped: run with sudo for it)")
    _sys_path.exit(0)

ordinary = next((p for p in pwd.getpwall() if p.pw_uid >= 1000 and p.pw_uid < 60000), None)
if ordinary is None:
    print("\nAll uninstall tests passed ✓ (the root part is skipped: no ordinary account)")
    _sys_path.exit(0)

with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    os.chmod(base, 0o755)
    home = base / "home"
    home.mkdir()
    make_home(home)
    for root, dirs, files in os.walk(home):
        for name in dirs + files + [""]:
            os.lchown(os.path.join(root, name), ordinary.pw_uid, ordinary.pw_gid)
    # A file in your folder that only root could delete: deleted as you, it
    # can't be, which shows the deleting really is done as you.
    trap = home / ".local" / "share" / "ensign-scan" / "logs"
    os.chown(trap, 0, 0)
    os.chmod(trap, 0o755)

    config_root, data_root = base / "etc-ensign-scan", base / "var-lib-ensign-scan"
    config_root.mkdir()
    (config_root / "config.toml").write_text("")
    data_root.mkdir()
    (data_root / "users" / str(ordinary.pw_uid)).mkdir(parents=True)
    real_roots = (protect.CONFIG_ROOT, protect.DATA_ROOT)
    protect.CONFIG_ROOT, protect.DATA_ROOT = config_root, data_root
    real_getpwuid = uninstall.pwd.getpwuid

    def fake_getpwuid(uid):
        found = real_getpwuid(uid)
        if uid != ordinary.pw_uid:
            return found
        return pwd.struct_passwd((found.pw_name, found.pw_passwd, found.pw_uid, found.pw_gid,
                                  found.pw_gecos, str(home), found.pw_shell))
    uninstall.pwd.getpwuid = fake_getpwuid
    os.environ["SUDO_UID"] = str(ordinary.pw_uid)
    try:
        code, text = run(uninstall.CONFIRM_WORD, export=False)
    finally:
        del os.environ["SUDO_UID"]
        uninstall.pwd.getpwuid = real_getpwuid
        protect.CONFIG_ROOT, protect.DATA_ROOT = real_roots
    assert not config_root.exists() and not data_root.exists(), text
    assert not (home / ".config" / "ensign-scan").exists(), text
    assert (home / ".local" / "share" / "ensign-scan" / "logs").exists(), \
        "a file only root can delete was deleted: your files must be deleted as you"
    assert code == 1 and "couldn't be deleted" in text, text
    assert (home / "elsewhere" / "mine.txt").exists()
    shutil.rmtree(home, ignore_errors=True)
    print("uninstall with sudo test passed ✓")

    # root's data_dir beside /var/lib/ensign-scan (a name that only starts
    # the same) is outside it, so Ensign's files there are found.
    data_root.mkdir()
    sibling = Path(str(data_root) + "2")
    sibling.mkdir()
    make_engine(f"sqlite:///{sibling / 'system.db'}").dispose()
    config_root.mkdir()
    (config_root / "config.toml").write_text(f'data_dir = "{sibling}"\n')
    protect.CONFIG_ROOT, protect.DATA_ROOT = config_root, data_root
    try:
        plan = uninstall.root_plan()
        assert str(sibling) in [i.path for i in plan.items], plan.items
        # A data root that isn't root's is left alone, and so are its databases.
        make_engine(f"sqlite:///{data_root / 'system.db'}").dispose()
        os.chown(data_root, ordinary.pw_uid, ordinary.pw_gid)
        plan = uninstall.root_plan()
        assert str(data_root) not in [i.path for i in plan.items], plan.items
        assert str(data_root / "system.db") not in plan.databases, plan.databases
    finally:
        protect.CONFIG_ROOT, protect.DATA_ROOT = real_roots
    for leftover in (config_root, data_root, sibling):
        shutil.rmtree(leftover, ignore_errors=True)
    print("root's data_dir checks passed ✓")


print("\nAll uninstall tests passed ✓")

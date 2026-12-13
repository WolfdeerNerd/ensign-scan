"""Couldn't check is not "isn't there".
Run: python3 tests/existence_checks_test.py   (as your normal user)

From Python 3.14, Path.is_file(), is_dir() and exists() return False for
every error, not only "no such file": a file in a folder that can't be
entered looks missing. Where that would change a result or say something
untrue, Ensign asks with os.stat() and tells the two apart:

1. an unreadable config file isn't replaced by the built-in defaults;
2. diagnostics doesn't call it "no config file";
3. diagnostics doesn't call an unreadable database "not found";
4. --read-only doesn't say there's no database yet;
5. you're still protected when root's folders for you can't be checked;
6. a ClamAV database file that can't be checked isn't left out of the
   rules for large files;
7. a scan target that can't be reached isn't called "not a directory".

These only fail on Python 3.14 and later on the old code; before 3.14 the
same calls raised.
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import bigrules, config as config_mod, db, diagnostics, protect  # noqa: E402
from ensign_scan.config import Config  # noqa: E402

os.environ.pop("ENSIGN_CONFIG", None)


@contextlib.contextmanager
def locked(folder: Path, mode: int = 0):
    folder.chmod(mode)
    try:
        yield
    finally:
        folder.chmod(0o755)


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        result = fn(*args, **kwargs)
    return result, " ".join(buf.getvalue().split())


work = Path(tempfile.mkdtemp())
cfg_dir = work / "config"
cfg_dir.mkdir()
cfg = cfg_dir / "config.toml"
cfg.write_text(f'data_dir = "{work / "data"}"\ndormant_after_days = 30\n')

# --- 1. An unreadable config isn't replaced by the defaults --------------------
config_mod.DEFAULT_CONFIG_PATH = cfg
config_mod.LEGACY_CONFIG_PATH = work / "no-legacy" / "config.toml"
with locked(cfg_dir):
    try:
        loaded = Config.load(None)
        raise AssertionError(f"an unreadable config was replaced by the built-in defaults "
                             f"(dormant_after_days={loaded.dormant_after_days}, not 30)")
    except PermissionError as exc:
        assert str(cfg) in str(exc) or exc.filename == str(cfg), exc
assert Config.load(None).dormant_after_days == 30
config_mod.DEFAULT_CONFIG_PATH = work / "none-here" / "config.toml"
assert Config.load(None).dormant_after_days != 30, "no config file at all: the defaults"
config_mod.DEFAULT_CONFIG_PATH = cfg

# --- 1b. ... nor by an old-location config (before 0.8.1) ----------------------
legacy = work / "legacy" / "config.toml"
legacy.parent.mkdir()
legacy.write_text("")
config_mod.LEGACY_CONFIG_PATH = legacy
with locked(cfg_dir):
    assert config_mod.default_config_path() == cfg, \
        "the config folder couldn't be checked, and the old-location config was used instead"
config_mod.LEGACY_CONFIG_PATH = work / "no-legacy" / "config.toml"
legacy_data = work / "legacy-data"
legacy_data.mkdir()
config_mod.LEGACY_DATA_DIR, config_mod.DEFAULT_DATA_DIR = legacy_data, cfg_dir / "data"
with locked(cfg_dir):
    assert config_mod.default_data_dir() == cfg_dir / "data", \
        "the data folder couldn't be checked, and the old-location one was used instead"

# --- 2. Diagnostics doesn't call it "no config file" ----------------------------
real_status = protect.status
protect.status = lambda: None
with locked(cfg_dir):
    lines, _ = diagnostics._config_section(None)
protect.status = real_status
text = " ".join(lines)
assert "no config file" not in text and "can't be read" in text, text

# --- 3. Diagnostics doesn't call an unreadable database "not found" --------------
data = work / "data"
data.mkdir()
(data / "ensign.db").write_bytes(b"")
plain = work / "plain.toml"
plain.write_text(f'data_dir = "{data}"\n')
c = Config.load(plain)
with locked(data):
    text = " ".join(diagnostics._database_section(c))
assert "not found" not in text and "can't be read" in text, text

# --- 4. --read-only doesn't say there's no database yet --------------------------
with locked(data):
    try:
        db._read_only_engine(c.db_url, None)
        raise AssertionError("an unreadable database was opened read-only")
    except db.ReadOnlyRefused as exc:
        assert "no database yet" not in str(exc) and "can't be read" in str(exc), str(exc)

# --- 5. Still protected when root's folders for you can't be checked -------------
root_cfg = work / "etc-ensign"
(root_cfg / "users" / "1000").mkdir(parents=True)
protect.CONFIG_ROOT, protect.DATA_ROOT = root_cfg, work / "var-lib-ensign"
assert protect.is_protected(1000) and not protect.is_protected(1001)
with locked(root_cfg):
    try:
        protected = protect.is_protected(1000)
    except OSError:
        protected = "raised"
assert protected is not False, "root's folders for you couldn't be checked, and you were taken as unprotected " \
                               "(so your own, unprotected decisions would be used)"

# --- 6. A ClamAV database file that can't be checked isn't left out -------------
clam = work / "clamav"
clam.mkdir()
(clam / "main.cvd").write_bytes(b"x")
assert [p.name for p in bigrules.database_files(clam)] == ["main.cvd"]
with locked(clam, 0o444):   # listable, but nothing in it can be looked at
    try:
        files = bigrules.database_files(clam)
    except OSError:
        files = "raised"
assert files != [], "a ClamAV database that couldn't be checked was left out without a word"

# --- 7. A scan target that can't be reached isn't "not a directory" --------------
from ensign_scan.scanner import Scanner  # noqa: E402

target = work / "outer" / "target"
target.mkdir(parents=True)
s = Scanner(c, clamd=None)
with locked(work / "outer"):
    _, out = quiet(s.scan_tree, target, scan=False)
assert "not a directory" not in out and "Permission denied" in out, out
s.engine.dispose()

print("All existence check tests passed ✓")

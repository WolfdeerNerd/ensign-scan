"""Whether you're protected, when root's folders can't be passed through.

--protect makes a folder of yours under both /etc/ensign-scan/users and
/var/lib/ensign-scan/users. A run as you checks for the first one; when it
can't pass through a folder on the way, it can't see whether you're protected.
Checked here, with stand-in roots in a temporary folder (run as an ordinary
user: root passes through any folder):

  * the other side is asked: your data folder there means you're protected,
    and the run stops (never "not protected"); its absence means you aren't;
  * if neither side can be passed, a `users` folder seen under either root
    shows --protect ran here, and the run stops;
  * with nothing to go on (both roots closed, as root's own folders can be
    on a machine where nobody ran --protect), you're not protected, as before.

    python3 tests/protect_status_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import os  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import protect  # noqa: E402

if os.geteuid() == 0:
    print("run as root, which passes through any folder: every protect_status test skipped")
    raise SystemExit(0)

UID = os.geteuid()
CLOSED, OPEN = 0o600, 0o711   # a folder its owner can't pass through, and one anyone can


def layout(tmp: Path, *, config_root, config_users=None, config_mine=False,
           data_root=OPEN, data_users=None, data_mine=False) -> None:
    """Stand-in roots: each folder made only if its mode is given (or, for
    yours, if asked), then closed or opened as given, deepest first."""
    made = []
    for root, users, mine, uid_dir in ((protect.CONFIG_ROOT, config_users, config_mine, protect.config_dir(UID)),
                                       (protect.DATA_ROOT, data_users, data_mine, protect.data_dir(UID))):
        root.mkdir()
        made.append(root)
        if users is not None:
            (root / "users").mkdir()
            if mine:
                uid_dir.mkdir()
                made.append(uid_dir)
            made.append(root / "users")
    modes = {protect.CONFIG_ROOT: config_root, protect.CONFIG_ROOT / "users": config_users,
             protect.DATA_ROOT: data_root, protect.DATA_ROOT / "users": data_users}
    for folder in reversed(made):
        os.chmod(folder, modes.get(folder) or OPEN)


def reopen() -> None:
    """Open every stand-in folder again, so the temporary folder can be removed."""
    for root in (protect.CONFIG_ROOT, protect.DATA_ROOT):
        for folder in (root, root / "users"):
            try:
                os.chmod(folder, 0o700)
            except FileNotFoundError:
                pass


def outcome() -> str:
    try:
        return "protected" if protect.status(UID) is not None else "not protected"
    except protect.Unsafe as exc:
        return f"stops: {exc}"


cases = [
    # (why, layout, expected start of the outcome)
    ("both roots closed, nothing seen: root's own folders on a machine nobody protected",
     dict(config_root=CLOSED, data_root=CLOSED), "not protected"),
    ("config side closed, your data folder there: you're protected",
     dict(config_root=CLOSED, data_users=OPEN, data_mine=True), "stops:"),
    ("config side closed, the data side shows no folder of yours: you aren't",
     dict(config_root=CLOSED, data_users=OPEN), "not protected"),
    ("config's users folder closed, data side closed: --protect ran here",
     dict(config_root=OPEN, config_users=CLOSED, data_root=CLOSED), "stops:"),
    ("config side closed, data's users folder closed: --protect ran here",
     dict(config_root=CLOSED, data_users=CLOSED), "stops:"),
]
for why, shape, expected in cases:
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        protect.CONFIG_ROOT, protect.DATA_ROOT = tmp / "etc-ensign", tmp / "var-lib-ensign"
        layout(tmp, **shape)
        try:
            got = outcome()
        finally:
            reopen()
        assert got.startswith(expected), f"{why}: expected {expected!r}, got {got!r}"
        if expected == "stops:":
            assert "couldn't check whether you are protected" in got, got
            assert "sudo" in got, f"{why}: the message should say how to fix it: {got}"
print("unpassable roots test passed ✓")

print("\nAll protect_status tests passed ✓")

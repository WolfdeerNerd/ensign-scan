"""Files personal by what they are (bynature.py).

Checked here:

  * what's on the list: histories, search indexes, clipboard stores,
    browser profiles, mail and chat, credential stores, core dumps, logs,
    VM disks; matched on whole folder names, and through symlinks;
  * what isn't: Documents, Downloads, a game's files, a folder whose name
    only contains one of those names;
  * the lists' warning is the red block for such a file, even when its
    contents show nothing, and even when they can't be read;
  * report refuses one, before reading it.

    python3 tests/bynature_test.py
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

from ensign_scan import bynature, fpreport, personal  # noqa: E402

H = "/home/USER"
personal_paths = {
    f"{H}/.bash_history": "a command history",
    f"{H}/.lesshst": "a command history",
    f"{H}/.local/share/baloo/index": "a search index",
    "/var/lib/plocate/plocate.db": "a list of every file on the system",
    f"{H}/.local/share/klipper/data/abc/abc": "a clipboard history",
    f"{H}/.cache/thumbnails/large/x.png": "a thumbnail cache (small copies of your pictures and documents)",
    f"{H}/.local/share/recently-used.xbel": "an activity record",
    f"{H}/.mozilla/firefox/x.default/places.sqlite": "browser profile data",
    f"{H}/.config/librewolf/librewolf/x/storage/default/y/idb/z.files/2741": "browser profile data",
    f"{H}/.config/BraveSoftware/Brave-Browser/Default/History": "browser profile data",
    f"{H}/.thunderbird/x.default/ImapMail/inbox": "mail",
    f"{H}/.config/discord/Local Storage/leveldb/000003.log": "chat history",
    f"{H}/.local/share/keyrings/login.keyring": "a credential store",
    f"{H}/.git-credentials": "a credential store",
    "/var/lib/systemd/coredump/core.app.1000.zst": "a core dump (a program's memory)",
    f"{H}/core.12345": "a core dump (a program's memory)",
    "/var/log/journal/x/system.journal": "a system log",
    f"{H}/VMs/windows.qcow2": "a virtual machine's disk",
    "/swapfile": "a swap file (a copy of memory)",
}
for path, expected in personal_paths.items():
    assert bynature.what(path) == expected, (path, bynature.what(path))
for path in (f"{H}/Documents/report.pdf", f"{H}/Downloads/setup.exe", f"{H}/Pictures/a.png",
             f"{H}/.local/share/Steam/steamapps/common/Example Game/game.dll",
             f"{H}/x.mozilla/file", f"{H}/projects/var/log.txt", f"{H}/notes/core.txt", "/usr/bin/python3"):
    assert bynature.what(path) is None, (path, bynature.what(path))
print("what's personal by nature test passed ✓")

with tempfile.TemporaryDirectory() as d:
    index = Path(d, ".local", "share", "baloo", "index")
    index.parent.mkdir(parents=True)
    index.write_bytes(b"nothing the content check knows")
    link = Path(d, "innocent.dat")
    link.symlink_to(index)
    assert bynature.what(str(link)) == "a search index", "through a symlink"

    # The lists: the red block, first, even with nothing found in it.
    notice = personal.list_warning(str(index))
    assert notice.loud and notice.lines[0].startswith("It's a search index: personal by what it is"), notice
    assert "report malware refuse it" in notice.lines[-1] and "report triage" in notice.lines[-1], notice
    index.chmod(0)
    try:
        notice = personal.list_warning(str(index))
        assert notice is not None and notice.loud, "unreadable: still personal by what it is"
        assert notice.lines[1] == ("Not checked for personal information: it couldn't be opened "
                                   "(Permission denied)."), notice
    finally:
        index.chmod(0o600)

    # report: refused before its contents are read.
    real_check = personal.check
    personal.check = lambda *a, **k: (_ for _ in ()).throw(AssertionError("read"))
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            assert fpreport._cleared(index, "0" * 64) is None
    finally:
        personal.check = real_check
    flat = " ".join(out.getvalue().split())
    assert "No report:" in flat and "It's a search index: personal by what it is" in flat, flat
    assert "look its SHA-256 up" in flat, flat
print("lists and report test passed ✓")

print("\nAll personal-by-nature tests passed ✓")

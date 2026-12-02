"""Files that are personal by what they are, whatever is in them.

personal.py finds what it can recognise in a file's bytes: your username,
a token, a password written out. Some files are personal however little
of that they show: a search index is a map of your home folder, a browser
profile holds your history and logins, a core dump is a program's memory.
A content check can miss what's in them; what they are says enough.

report refuses such a file, and the infected and allowed lists say so
under it. A file in Documents, Downloads or Pictures isn't on this list:
an installer downloaded there is the usual false positive, so those get a
warning instead (fpreport._personal_folder).

Matched on the path as named and as its symlinks resolve: whole folder
names, in order, anywhere in the path (".mozilla" matches
/home/USER/.mozilla/..., not /home/USER/x.mozilla/...).
"""
from __future__ import annotations

import os
import re

from . import secrets, shellhist

# (what it is, folder names in a row that a path must contain)
_FOLDERS: list[tuple[str, tuple[str, ...]]] = [
    # Records of what you do
    ("a search index", (".local", "share", "baloo")),
    ("a search index", (".local", "share", "tracker")),
    ("a search index", (".cache", "tracker3")),
    ("a list of every file on the system", ("var", "lib", "mlocate")),
    ("a list of every file on the system", ("var", "lib", "plocate")),
    ("a list of every file on the system", ("var", "lib", "locate")),
    ("an activity record", (".local", "share", "kactivitymanagerd")),
    ("an activity record", (".local", "share", "zeitgeist")),
    ("an activity record", (".local", "share", "RecentDocuments")),
    ("a clipboard history", (".local", "share", "klipper")),
    ("a clipboard history", (".cache", "cliphist")),
    ("a clipboard history", (".local", "share", "copyq")),
    ("a clipboard history", (".config", "copyq")),
    ("a thumbnail cache (small copies of your pictures and documents)", (".cache", "thumbnails")),
    ("a thumbnail cache (small copies of your pictures and documents)", (".thumbnails",)),
    ("an editor's history", (".local", "state", "nvim", "shada")),
    # Your communications and accounts
    ("browser profile data", (".mozilla",)),
    ("browser profile data", (".librewolf",)),
    ("browser profile data", (".config", "librewolf")),
    ("browser profile data", (".config", "chromium")),
    ("browser profile data", (".config", "google-chrome")),
    ("browser profile data", (".config", "google-chrome-beta")),
    ("browser profile data", (".config", "google-chrome-unstable")),
    ("browser profile data", (".config", "BraveSoftware")),
    ("browser profile data", (".config", "vivaldi")),
    ("browser profile data", (".config", "opera")),
    ("browser profile data", (".config", "microsoft-edge")),
    ("browser profile data", (".var", "app", "org.mozilla.firefox")),
    ("browser profile data", (".var", "app", "io.gitlab.librewolf-community")),
    ("browser profile data", (".var", "app", "org.chromium.Chromium")),
    ("browser profile data", (".var", "app", "com.brave.Browser")),
    ("mail", (".thunderbird",)),
    ("mail", (".local", "share", "evolution")),
    ("mail", (".config", "evolution")),
    ("chat history", (".config", "discord")),
    ("chat history", (".config", "Signal")),
    ("chat history", (".local", "share", "TelegramDesktop")),
    ("chat history", (".config", "Element")),
    ("chat history", (".config", "Slack")),
    ("a credential store", (".local", "share", "keyrings")),
    ("a credential store", (".local", "share", "kwalletd")),
    ("a credential store", (".password-store",)),
    ("a credential store", (".config", "gh")),
    ("a credential store", (".aws",)),
    ("a credential store", (".kube",)),
    ("a credential store", (".gnupg",)),
    ("a credential store", (".ssh",)),
    # Snapshots of memory, and the system's records
    ("a core dump (a program's memory)", ("var", "lib", "systemd", "coredump")),
    ("a core dump (a program's memory)", ("var", "crash")),
    ("a system log", ("var", "log")),
]
_NAMES = {
    ".lesshst": "a command history", ".viminfo": "an editor's history", ".wget-hsts": "a download history",
    "recently-used.xbel": "an activity record", ".netrc": "a credential store",
    ".git-credentials": "a credential store", ".xsession-errors": "a session log",
    "swapfile": "a swap file (a copy of memory)", "hiberfil.sys": "a hibernation file (a copy of memory)",
    "pagefile.sys": "a swap file (a copy of memory)",
}
# A virtual machine's disk: everything that machine held, yours included.
_VM_DISKS = (".qcow2", ".qcow", ".vdi", ".vmdk", ".vhd", ".vhdx")
_CORE = re.compile(r"core(\.\d+)?")


def _parts(path: str) -> list[str]:
    return [p for p in path.split("/") if p]


def _has_run(parts: list[str], run: tuple[str, ...]) -> bool:
    n = len(run)
    return any(tuple(parts[i:i + n]) == run for i in range(len(parts) - n + 1))


def _what(path: str) -> str | None:
    parts = _parts(path)
    if not parts:
        return None
    name = parts[-1]
    if shellhist.is_history(path):
        return "a command history"
    if name in _NAMES:
        return _NAMES[name]
    if name.lower().endswith(_VM_DISKS):
        return "a virtual machine's disk"
    if _CORE.fullmatch(name):
        return "a core dump (a program's memory)"
    for what, run in _FOLDERS:
        if _has_run(parts, run):
            return what
    if secrets.is_high_confidence_secrets_path(path):
        return "a credential file"
    return None


def what(path: str) -> str | None:
    """What makes the file personal by nature ("a search index"), or None.
    The path as named, then as its symlinks resolve."""
    found = _what(path)
    if found is None:
        real = os.path.realpath(path)
        if real != path:
            found = _what(real)
    return found


def line(what_it_is: str) -> str:
    """The sentence the lists, triage and report say about such a file."""
    return (f"It's {what_it_is}: personal by what it is, whatever Ensign's check of its contents "
            f"finds or misses.")

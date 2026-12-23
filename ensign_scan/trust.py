"""Can anyone besides root change what a path names?

Under sudo, Ensign must not read a config or write into a folder that
another user can change. If it did, anything running as that user (the
malware Ensign is looking for) could:

  * edit the config: add its own folder to `excludes` and hide from the
    root scan, or point `data_dir` anywhere on the system;
  * plant a symlink where root writes: root follows it and truncates or
    overwrites whatever file it points to (/etc/shadow, say);
  * swap the database for a crafted file, which root then parses.

So as root, every place Ensign reads its config from or writes to must pass
untrusted_reason(): the path and every folder above it are owned by root and
not writable by group or others. Symlinks along the way are allowed only if
root owns them, and their target is checked the same way. A part of the path
that doesn't exist yet is fine: it's inside a folder only root can write to,
and Ensign creates it with umask 077.

This mirrors OpenSSH's StrictModes, and git's refusal (since CVE-2022-24765)
to use a repository another user owns.
"""
from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

_MAX_SYMLINKS = 40  # the kernel's own limit (MAXSYMLINKS)


def untrusted_reason(path: Path | str) -> str | None:
    """None if only root can change what `path` names, else the reason why not."""
    return _walk(os.path.abspath(path), 0)


def _walk(path: str, followed: int) -> str | None:
    if followed > _MAX_SYMLINKS:
        return f"{path}: too many symlinks"
    parts = Path(path).parts          # ("/", "var", "lib", ...)
    current = parts[0]
    st = os.lstat(current)
    why = _not_root_only(current, st)
    if why:
        return why
    shared = _is_shared(st)
    for i, part in enumerate(parts[1:], start=1):
        if part == ".":
            continue
        if part == "..":
            # Lexical is right here: `current` has no symlinks in it (each
            # one was replaced by its target), so its parent is the real one.
            current = os.path.dirname(current)
            shared = _is_shared(os.lstat(current))   # an ancestor already checked: it exists
            continue
        candidate = os.path.join(current, part)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            if shared:
                # In /tmp, say, anyone could create this name before root does.
                return f"{candidate} doesn't exist yet, and another user could create it first in {current}"
            return None   # the rest gets created by root, inside a root-only folder
        except OSError as exc:
            # Not a directory, permission denied (even root, in some
            # containers or on /proc), a name too long: refuse, don't crash.
            return f"couldn't check {candidate}: {exc.strerror or exc}"
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid != 0:
                return f"{candidate} is a symlink owned by uid {st.st_uid}, not root"
            try:
                link = os.readlink(candidate)
            except OSError as exc:
                return f"couldn't read the symlink {candidate}: {exc.strerror or exc}"
            target = os.path.join(current, link)   # an absolute target replaces `current`
            return _walk(os.path.join(target, *parts[i + 1:]), followed + 1)
        why = _not_root_only(candidate, st)
        if why:
            return why
        shared = _is_shared(st)
        current = candidate
    if shared:
        return f"{current} is shared: other users can create files in it"
    return None


def _is_shared(st: os.stat_result) -> bool:
    """A root-owned sticky folder others can write to, like /tmp."""
    return bool(st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def _not_root_only(path: str, st: os.stat_result) -> str | None:
    """Why only-root can't be assumed for this one entry, or None.

    A root-owned folder with the sticky bit (like /tmp, mode 1777) may be
    writable by others: they can add entries, but can't rename or delete
    root's. So it's allowed on the way to something root already owns,
    never as the place itself, or above a name that doesn't exist yet
    (_walk checks both)."""
    if st.st_uid != 0:
        return f"{path} is owned by uid {st.st_uid}, not root"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        if stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX:
            return None
        return f"{path} can be changed by other users (mode {stat.S_IMODE(st.st_mode):o})"
    return None


# Where the tools Ensign runs are looked for: the system's own folders, never
# your PATH. What clamscan and the package manager say is evidence, so a
# "clamscan" or "pacman" earlier in your PATH (~/.local/bin, say) -- which
# anything running as you could put there -- could answer for every file.
# The same list sudo uses (secure_path).
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def system_command(name: str) -> tuple[str | None, str | None]:
    """(`name`'s absolute path, None), or (None, why it can't be used): not
    in the system's folders, or someone besides root could change it (the
    file or a folder above it)."""
    found = shutil.which(name, path=SYSTEM_PATH)
    if found is None:
        return None, f"the '{name}' command isn't in the system's folders"
    why = untrusted_reason(found)
    if why:
        return None, f"{found} could be changed by someone besides root ({why})"
    return found, None


# How to get a copy of Ensign that `sudo ensign-scan` finds and only root can
# change: pipx's --global puts it in /opt/pipx, with the command in
# /usr/local/bin, both root's. Checked with pipx 1.22: older releases lack
# --global, or take it only before the subcommand.
INSTALL_FOR_ROOT = "sudo pipx install --global ensign-scan"


def sudo_note() -> str:
    """What to add to a hint that tells you to run Ensign with sudo: "" if
    `sudo ensign-scan` would run a copy only root can change, else why it
    won't and how to get one, starting with a space, to follow the hint's
    last sentence.

    sudo looks for commands only in the system's folders (SYSTEM_PATH), so
    pipx's default ~/.local/bin isn't found. A copy found there that someone
    besides root can change mustn't be run as root at all: sudo would run
    whatever was changed in it. As root it's "": this run is that command."""
    if os.geteuid() == 0:
        return ""
    found, why = system_command("ensign-scan")
    if found is not None:
        return ""
    if shutil.which("ensign-scan", path=SYSTEM_PATH) is None:
        note = " But sudo won't find ensign-scan: it isn't in the system's folders, the only ones sudo looks in."
        own = untrusted_reason(Path(__file__).resolve().parent)
        if own:
            note += (" Don't give sudo this copy's path instead: it can be changed without root"
                     f" ({own}), and sudo would run any change to it as root.")
    else:
        # why: "<path> could be changed by someone besides root (<reason>)"
        note = f" But {why}, and it's the ensign-scan sudo would run: as root, with any change made to it."
    return note + f" First install a copy only root can change: {INSTALL_FOR_ROOT}"


def clean_env() -> dict[str, str]:
    """The environment for a tool Ensign runs: yours, minus the dynamic
    loader's variables (LD_PRELOAD and the like), which could load other
    code into it."""
    return {k: v for k, v in os.environ.items() if not k.startswith("LD_")}

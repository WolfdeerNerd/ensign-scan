"""Package-manager backends: which package owns a file, and do installed
files still match what their packages put there. Read-only and local.

Which backend runs is chosen from /etc/os-release (the distribution's ID
and ID_LIKE), not from which commands happen to be installed: Arch's
repositories carry rpm-tools and the AUR has dpkg, so "use whatever
binary exists" could ask the wrong package manager and trust its answer.
The `package_verification` config setting can force a backend or turn
verification off.
"""
from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import NamedTuple

from .base import Backend
from .dpkg import DpkgBackend
from .none import NoneBackend
from .pacman import PacmanBackend
from .rpm import RpmBackend

BACKENDS: dict[str, type[Backend]] = {
    "pacman": PacmanBackend,
    "dpkg": DpkgBackend,
    "rpm": RpmBackend,
}

# Values accepted by the `package_verification` config setting.
CHOICES = ("auto", "off", *BACKENDS)

# os-release ID / ID_LIKE value -> backend name. Derivatives name their
# parent in ID_LIKE (Manjaro: "arch", Mint: "ubuntu debian", Rocky:
# "rhel centos fedora", openSUSE: "suse opensuse"), so one entry covers a
# whole family.
_FAMILIES = {
    "arch": "pacman",
    "debian": "dpkg",
    "ubuntu": "dpkg",
    "fedora": "rpm",
    "rhel": "rpm",
    "centos": "rpm",
    "suse": "rpm",
    "opensuse": "rpm",
    "mageia": "rpm",
}

_OS_RELEASE_PATHS = (Path("/etc/os-release"), Path("/usr/lib/os-release"))


def read_os_release(paths=_OS_RELEASE_PATHS) -> dict[str, str]:
    """Parse os-release (KEY=value lines, values optionally quoted).
    /etc/os-release first, /usr/lib/os-release as the spec's fallback.
    Returns {} if neither can be read."""
    for path in paths:
        try:
            text = Path(path).read_text()
        except OSError:
            continue
        info: dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            try:
                parts = shlex.split(value)
            except ValueError:  # unbalanced quote: keep the raw text
                parts = [value]
            info[key.strip()] = " ".join(parts)
        return info
    return {}


def detect(os_release: dict[str, str] | None = None) -> Backend:
    """Pick the backend for this distribution, or NoneBackend with a reason."""
    info = read_os_release() if os_release is None else os_release
    ids = [info.get("ID", "")] + info.get("ID_LIKE", "").split()
    for distro in ids:
        name = _FAMILIES.get(distro.lower())
        if name:
            backend = BACKENDS[name]()
            if backend.available():
                return backend
            return NoneBackend(f"{name} expected for this distribution, but it isn't available"
                               + _why(backend))
    if not info:
        return NoneBackend("couldn't identify the distribution (no readable os-release)")
    return NoneBackend("no supported package manager for this distribution yet")


def _why(backend: Backend) -> str:
    why = backend.why_unavailable()
    return f" ({why})" if why else ""


def select(setting: str = "auto", os_release: dict[str, str] | None = None) -> Backend:
    """The backend for a `package_verification` value. Config validation
    has already rejected unknown values, so anything else is a bug."""
    if setting == "off":
        return NoneBackend('package_verification = "off"')
    if setting == "auto":
        return detect(os_release)
    backend = BACKENDS[setting]()
    if not backend.available():
        return NoneBackend(f'package_verification = "{setting}", but {setting} isn\'t available' + _why(backend))
    return backend


_active: Backend | None = None


def configure(setting: str) -> Backend:
    """Choose the backend for this run. Called once at startup, like
    secrets.load_custom(), so reports don't need it passed through."""
    global _active
    _active = select(setting)
    return _active


def active() -> Backend:
    """The backend for this run (auto-detected if configure() wasn't called)."""
    global _active
    if _active is None:
        _active = select("auto")
    return _active


# ----------------------------------------------------------------------
# Where did these files come from?
# ----------------------------------------------------------------------

# Origin states, from most to least reassuring.
FROM_PACKAGE = "package"      # a package owns it, and it matches what the package installed
MODIFIED = "modified"         # a package owns it, and it differs from what the package installed
OWNED = "owned"               # a package owns it, but it couldn't be compared
UNOWNED = "unowned"           # the package manager says no package owns it
UNKNOWN = "unknown"           # no answer (no package manager, or an error)


def _same_file_key(path: str) -> str:
    """The path with its directories resolved, the file itself not (as the
    dpkg and rpm backends do), so /lib/x from a package record and
    /usr/lib/x found on disk compare equal on a merged-/usr system."""
    head, tail = os.path.split(path)
    return os.path.join(os.path.realpath(head or "/"), tail)


class Origin(NamedTuple):
    """What the package manager said about one file."""
    state: str
    package: str | None = None
    reasons: tuple[str, ...] = ()   # the differences, in its words; or why it couldn't compare
    is_config: bool = False         # a file the package expects you to edit (pacman backup, ...)


def origins(paths: list[str], backend: Backend | None = None) -> dict[str, tuple[str, str | None]]:
    """{path: (state, package name)} for each path; see details()."""
    return {p: (o.state, o.package) for p, o in details(paths, backend).items()}


def details(paths: list[str], backend: Backend | None = None) -> dict[str, Origin]:
    """{path: Origin} for each path; see the states above.

    One batched owner lookup, then one verify of just the owning packages.
    Only FROM_PACKAGE means "checked and unchanged", and it needs evidence,
    not silence: nothing in the output left unplaced, no doubt from the
    exit code, and (pacman) the package's own summary line. Anything the
    package manager couldn't confirm -- no answer, an error, a package
    removed in between, a line Ensign couldn't place, no summary -- comes
    out as OWNED or UNKNOWN instead, so a doubt never makes a file look
    verified. A file the package manager did say differs stays MODIFIED.
    """
    backend = backend or active()
    result: dict[str, Origin] = {p: Origin(UNKNOWN) for p in paths}
    if not paths or backend.name == "none":
        return result
    owners = backend.owners(paths)
    packages = sorted({name for name in owners.values() if name})
    for path, name in owners.items():
        result[path] = Origin(OWNED, name) if name else Origin(UNOWNED)
    if not packages:
        return result
    check = backend.verify_packages(packages)
    if check is None or check.error:
        # the check itself didn't run or finish: owned, not verified
        why = "the package check couldn't run" if check is None else check.error
        for path, name in owners.items():
            if name:
                result[path] = Origin(OWNED, name, (why,))
        return result
    # Whether this batch's silence can be trusted at all.
    doubt = check.doubt or (f"{backend.label} printed a line Ensign couldn't place: {check.unparsed[0]}"
                            if check.unparsed else None)
    found: dict[str, list] = {}   # key -> its mismatch lines
    for m in check.mismatches:
        found.setdefault(_same_file_key(m.filepath), []).append(m)
    for path, name in owners.items():
        if not name:
            continue
        lines = found.get(_same_file_key(path))
        if not lines:
            if doubt:
                result[path] = Origin(OWNED, name, (doubt,))
            elif check.summarized is not None and name not in check.summarized:
                result[path] = Origin(OWNED, name, (f"{backend.label} printed no summary for {name}, "
                                                    f"so it may not have checked it",))
            else:
                result[path] = Origin(FROM_PACKAGE, name)
            continue
        reasons = tuple(dict.fromkeys(m.reason for m in lines))
        config = any(m.is_config for m in lines)
        if any(not m.unverified for m in lines):   # a difference that was really checked
            result[path] = Origin(MODIFIED, name, reasons, config)
        else:   # only unverified lines for it: stays OWNED
            result[path] = Origin(OWNED, name, reasons, config)
    return result

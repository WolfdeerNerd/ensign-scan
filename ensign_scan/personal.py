"""A quick check for personal information inside a file.

Before a file goes to ClamAV (a report sends the whole file to Cisco,
who keep it), or anywhere else, it's worth knowing whether it holds
anything that identifies you. This looks for:

- you: your username, your real name (from the system's user record),
  your hostname and your home folder's path, as plain text and as UTF-16
  (how Windows programs often store text);
- email addresses;
- common credential formats: private keys, and AWS, GitHub, Slack and
  Google keys, and web tokens (JWTs).

It's a quick check, not a guarantee. It finds what it looks for and
nothing else: a photo of you, an address, or your name spelled another
way all pass. So it only ever says what it found, never that a file holds
nothing personal.

Nothing it finds is printed as it is: the screen says "your username,
3 times", never the username, and email addresses are masked.
"""
from __future__ import annotations

import hashlib
import os
import pwd
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path

from .config import HOME

CAVEAT = ("A quick check, not a guarantee: it looks for your username, real name, hostname, home "
          "folder's path, email addresses and common credential formats, and nothing else.")

_CHUNK = 8 * 2**20
_OVERLAP = 4096
# Words too common to mean you, even as a whole word.
_COMMON = {"root", "user", "users", "admin", "test", "guest", "home", "default", "nobody", "steam",
           "localhost", "linux", "debian", "ubuntu", "fedora", "arch", "archlinux"}

_PATTERNS = {
    "private-key": (rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
                    "a private key"),
    "aws-key": (rb"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])", "an AWS access key"),
    "github-token": (rb"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,255}", "a GitHub token"),
    "slack-token": (rb"(?<![A-Za-z0-9])xox[abpors]-[A-Za-z0-9-]{10,}", "a Slack token"),
    "google-key": (rb"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])", "a Google API key"),
    "jwt": (rb"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            "a web token (JWT)"),
    "email": (rb"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*"
              rb"\.[A-Za-z]{2,24}(?![A-Za-z0-9-])", "email addresses"),
}


# What a find says about the file. A credential can be used by whoever has
# the file; "yours" says whose the file is. Either means the file must not
# be handed to anyone (fpreport refuses to prepare a report for it). Email
# addresses alone are often someone else's (a program's authors), and in a
# file that's exactly what Steam or a package shipped, they're public.
CREDENTIALS = ("private-key", "aws-key", "github-token", "slack-token", "google-key", "jwt")
YOURS = ("username", "real-name", "hostname", "home-path")


@dataclass
class Found:
    kind: str          # username, real-name, hostname, home-path, email, private-key, ...
    label: str         # how it's said on screen
    count: int
    first: int         # offset of the first one
    example: str | None = None   # emails only, masked


@dataclass
class Result:
    checked: int                   # bytes read
    whole: bool                    # the whole file was read
    found: list[Found] = field(default_factory=list)
    note: str | None = None
    sha256: str | None = None      # of what was read, when it was the whole file

    def credentials(self) -> list[Found]:
        return [f for f in self.found if f.kind in CREDENTIALS]

    def yours(self) -> list[Found]:
        return [f for f in self.found if f.kind in YOURS]

    def keep_private(self) -> bool:
        """Holds a credential, or something that says it's yours: not to be
        handed to anyone, ClamAV included."""
        return bool(self.credentials() or self.yours())

    def summary(self, kinds: tuple[str, ...] | None = None) -> str:
        parts = []
        for f in self.found:
            if kinds is not None and f.kind not in kinds:
                continue
            if f.kind == "email":
                parts.append(f.label)   # says how many itself
            else:
                parts.append(f"{f.label} ({f'{f.count:,} times' if f.count > 1 else 'once'})")
        return ", ".join(parts)


def _you() -> dict[str, tuple[str, bytes]]:
    """kind -> (label, text) for what identifies the person Ensign runs for."""
    out: dict[str, tuple[str, bytes]] = {}
    try:
        entry = pwd.getpwuid(os.stat(HOME).st_uid)
        username, gecos = entry.pw_name, entry.pw_gecos.split(",")[0].strip()
    except (OSError, KeyError):
        username, gecos = HOME.name, ""
    if len(username) >= 3 and username.lower() not in _COMMON:
        out["username"] = ("your username", username.encode("utf-8", "surrogateescape"))
    if len(gecos) >= 5 and " " in gecos:
        out["real-name"] = ("your real name", gecos.encode("utf-8", "surrogateescape"))
    host = socket.gethostname().split(".")[0]
    if len(host) >= 3 and host.lower() not in _COMMON:
        out["hostname"] = ("your hostname", host.encode("utf-8", "surrogateescape"))
    if str(HOME) not in ("/", "/root"):
        out["home-path"] = ("your home folder's path", os.fsencode(HOME))
    return out


def _whole_word(text: bytes) -> list[bytes]:
    """Patterns for text as a whole word, in UTF-8 and UTF-16LE."""
    plain = re.escape(text)
    wide = b"".join(re.escape(bytes([c])) + b"\\x00" for c in text)
    edge = rb"(?<![A-Za-z0-9_])"
    tail = rb"(?![A-Za-z0-9_])"
    # In UTF-16 the byte before each character is 0, so the edges look one
    # character (two bytes) out.
    return [edge + plain + tail, rb"(?<![A-Za-z0-9_]\x00)" + wide + rb"(?![A-Za-z0-9_]\x00)"]


def _mask(email: bytes) -> str:
    local, _, domain = email.decode("latin-1").partition("@")
    return f"{local[:1]}…@{domain[:1]}…{domain[domain.rfind('.'):]}" if "." in domain else f"{local[:1]}…@…"


def _patterns() -> list[tuple[str, str, re.Pattern]]:
    patterns: list[tuple[str, str, re.Pattern]] = []
    for kind, (label, text) in _you().items():
        for regex in _whole_word(text):
            patterns.append((kind, label, re.compile(regex)))
    for kind, (regex, label) in _PATTERNS.items():
        patterns.append((kind, label, re.compile(regex)))
    return patterns


def check_bytes(data: bytes) -> Result:
    """The same check, on bytes held in memory (a sample cut from a file)."""
    import io
    return _check(io.BytesIO(data), len(data), None)


def check(path: Path, limit: int | None = None) -> Result:
    """Look for personal information in the file at `path`, reading at
    most `limit` bytes (None: all of it). Raises OSError if it can't be read
    (NotScannable, an OSError, if it isn't a regular file; an empty one
    holds nothing).

    Opened the way the scanner opens files: a flagged file swapped for a
    FIFO (anything running as you can do that, and the infected list is
    also printed at the end of a run with sudo) is refused rather than
    waited on forever. The size is the opened file's own."""
    import stat

    from .fsutil import _SCAN_OPEN_FLAGS, NotScannable
    fd = os.open(path, _SCAN_OPEN_FLAGS)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotScannable(f"{path}: not a regular file when opened")
        return _check(fh, st.st_size, limit)


def _check(fh, size: int, limit: int | None) -> Result:
    patterns = _patterns()
    seen: dict[str, set[int]] = {}
    firsts: dict[str, int] = {}
    labels: dict[str, str] = {}
    examples: dict[str, str] = {}
    stop = size if limit is None else min(size, limit)
    offset, tail = 0, b""
    digest = hashlib.sha256()
    while offset < stop:
        chunk = fh.read(min(_CHUNK, stop - offset))
        if not chunk:
            break
        digest.update(chunk)
        data, base = tail + chunk, offset - len(tail)
        for kind, label, regex in patterns:
            for m in regex.finditer(data):
                at = base + m.start()
                hits = seen.setdefault(kind, set())
                if at not in hits:
                    hits.add(at)
                    labels[kind] = label
                    firsts[kind] = min(firsts.get(kind, at), at)
                    if kind == "email" and kind not in examples:
                        examples[kind] = _mask(m.group(0))
        offset += len(chunk)
        tail = data[-_OVERLAP:]
    result = Result(offset, offset >= size)
    if result.whole and not fh.read(1):   # nothing more: what was read is the whole file
        result.sha256 = digest.hexdigest()
    order = ["private-key", "aws-key", "github-token", "slack-token", "google-key", "jwt",
             "username", "real-name", "hostname", "home-path", "email"]
    for kind in order:
        if kind in seen:
            label = labels[kind]
            count = len(seen[kind])
            if kind == "email" and count > 1:
                label = f"{count:,} email addresses, such as {examples[kind]}"
            elif kind == "email":
                label = f"an email address ({examples[kind]})"
            result.found.append(Found(kind, label, count, firsts[kind],
                                      examples.get(kind) if kind == "email" else None))
    if not result.whole:
        from .fsutil import human_size
        result.note = f"Only the first {human_size(stop)} of {human_size(size)} were checked."
    return result


@dataclass
class Notice:
    """What the lists say about personal information in a file."""
    loud: bool                  # a credential or something of yours: the red block
    lines: list[str]            # plain text, one sentence or list each


def warning(result: Result, public: str | None = None) -> Notice | None:
    """The warning for a file in the infected or allowed list, or None.
    public: who shipped exactly this content ("Steam", "the package
    manager"), when the check read that same content: then email addresses
    in it are public, not yours, and only mentioned. A credential or your
    own details are never played down."""
    if not result.found:
        return None
    lines = []
    for f in result.credentials():
        times = f"{f.count:,} times" if f.count > 1 else "once"
        lines.append(f"{f.label[0].upper()}{f.label[1:]} ({times}): anyone who has this file can use "
                     f"it. Revoke it where it was issued, then remove it from the file.")
    if result.yours():
        lines.append(f"Yours: {result.summary(YOURS)}.")
    emails = [f for f in result.found if f.kind == "email"]
    if not lines:
        what, one = emails[0].label, emails[0].count == 1
        if public:
            return Notice(False, [f"Has {what}. It's exactly what {public} shipped, so "
                                   f"{'it is' if one else 'they are'} public, not yours."])
        return Notice(False, [f"Has {what}. {'It' if one else 'They'} may not be yours (programs "
                               f"carry their authors'); look before uploading or submitting it anywhere."])
    if emails:
        lines.append(f"Also: {emails[0].label}.")
    lines.append("Don't upload or submit this file anywhere: ensign-scan report refuses it.")
    return Notice(True, lines)


def list_warning(path: str, public: str | None = None, digest: str | None = None) -> Notice | None:
    """warning() for the file at `path`, checked whole, however large. A
    file that can't be read is skipped, and nothing is claimed about it.
    public counts only when what was read is `digest`, the content whoever
    shipped it vouches for."""
    try:
        found = check(Path(path))
    except OSError:
        return None
    if public and (digest is None or found.sha256 != digest):
        public = None
    return warning(found, public)

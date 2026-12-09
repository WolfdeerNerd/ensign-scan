"""A quick check for personal information inside a file.

Before a file goes to ClamAV (a report sends the whole file to Cisco,
who keep it), or anywhere else, it's worth knowing whether it holds
anything that identifies you. This looks for:

- you: your username, your real name (from the system's user record),
  your hostname and your home folder's path, as plain text and as UTF-16
  (how Windows programs often store text);
- email addresses;
- common credential formats: private keys, and AWS, GitHub, Slack and
  Google keys, and web tokens (JWTs);
- passwords written out: a setting or variable named like a password with
  a value (DB_PASSWORD=..., "password": "...", --password ...), a
  password in a web address (https://name:password@host), sshpass -p.
  Never your login password itself: Ensign doesn't know it and never asks.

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
          "folder's path, email addresses, common credential formats and passwords written out "
          "(as in DB_PASSWORD=...), and nothing else.")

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
CREDENTIALS = ("private-key", "aws-key", "github-token", "slack-token", "jwt", "password")
# Google API keys ("AIza...") are made to be built into browsers and apps,
# and Google limits each to its owner's use: one in a program (a browser's
# own library, say) is its vendor's, not yours. So it's said, with what to
# check if it is yours, but doesn't by itself make a file private.
MAYBE_PUBLIC = ("google-key",)
YOURS = ("username", "real-name", "hostname", "home-path")

# A password written out. Each pattern's value is the group "v", checked by
# _looks_like_password(): programs are full of "password=%s" and "Password:
# Incorrect", which aren't one.
_NAMED = rb"(?<![A-Za-z0-9_])[A-Za-z0-9_]*(?i:password|passwd|passphrase)"
_PASSWORDS = [
    # DB_PASSWORD=value, password='value', export PASSWD="value"
    _NAMED + rb"""["']?=["']?(?P<v>[\x21-\x7e]{6,128})""",
    # "password": "value" (JSON), password: value at the start of a line (YAML)
    rb'"' + _NAMED[len(rb"(?<![A-Za-z0-9_])"):] + rb'"\s*:\s*"(?P<v>[\x21-\x7e]{6,128}?)"',
    rb"(?m)^[ \t]*" + _NAMED[len(rb"(?<![A-Za-z0-9_])"):] + rb":[ \t]+(?P<v>[\x21-\x7e]{6,128})[ \t]*$",
    # --password value, sshpass -p value, mysql -pvalue
    rb"--password[ =](?P<v>[\x21-\x7e]{6,128})",
    rb"sshpass[ \t]+-p[ \t]*(?P<v>[\x21-\x7e]{4,128})",
    rb"(?<![A-Za-z0-9_])mysql(?:dump)?[ \t][^\n]{0,200}?[ \t]-p(?P<v>[\x21-\x7e]{4,128})",
    # scheme://name:password@host
    rb"[A-Za-z][A-Za-z0-9+.-]{1,15}://[A-Za-z0-9._%-]{1,64}:(?P<v>[\x21-\x2e\x30-\x39\x3b-\x3f\x41-\x7e]{6,128})@[A-Za-z0-9.-]+",
]
_NOT_PASSWORDS = {b"password", b"passwd", b"passphrase", b"changeit", b"example", b"secret", b"pass",
                  b"yourpassword", b"your_password", b"mypassword", b"none", b"null", b"true", b"false"}


def _looks_like_password(value: bytes) -> bool:
    """A value that's plausibly a real password, not a placeholder or a
    format string: no %, <, >, $, {, }, [, ], backslash or quote, nor the word
    "password" itself (usage text's "--password=user-password"); not one character
    repeated (******); not a stand-in word; and with a digit or a symbol in
    it. Letters alone, in a program, are nearly always a word ("Password:
    Incorrect"), so a password of letters only isn't found: a quick check,
    not a guarantee."""
    value = value.strip(b"\"';,.:()]")
    if len(value) < 4 or any(c in value for c in b"%<>${}[]\\\"'"):
        return False
    if any(word in value.lower() for word in (b"password", b"passwd", b"passphrase")):
        return False   # a placeholder in usage text: --password=user-password
    if len(set(value)) == 1 or value.lower() in _NOT_PASSWORDS:
        return False
    return not value.isalpha()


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
    examples: int = 0              # well-known documentation examples, not counted (_known_example)
    program: bool = False          # its first bytes say it's a program or a script (filekind)

    def credentials(self) -> list[Found]:
        return [f for f in self.found if f.kind in CREDENTIALS]

    def yours(self) -> list[Found]:
        return [f for f in self.found if f.kind in YOURS]

    def maybe_public(self) -> list[Found]:
        return [f for f in self.found if f.kind in MAYBE_PUBLIC]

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
    """Patterns for text as a whole word, in UTF-8 and UTF-16 (little- and
    big-endian)."""
    plain = re.escape(text)
    wide = b"".join(re.escape(bytes([c])) + b"\\x00" for c in text)
    # Big-endian, started at the first character's own byte (the 0 before
    # it is looked behind for), so a find in text that fits both orders is
    # at the same offset either way, and counted once.
    wide_be = b"\\x00".join(re.escape(bytes([c])) for c in text)
    edge = rb"(?<![A-Za-z0-9_])"
    tail = rb"(?![A-Za-z0-9_])"
    # In UTF-16 each character is two bytes, one of them 0, so the edges
    # look one character (two bytes) out.
    return [edge + plain + tail, rb"(?<![A-Za-z0-9_]\x00)" + wide + rb"(?![A-Za-z0-9_](?:\x00|\Z))",
            rb"(?<![A-Za-z0-9_]\x00)(?<=\x00)" + wide_be + rb"(?!\x00[A-Za-z0-9_])"]


# Runs of printable ASCII stored as UTF-16, little- and big-endian.
_WIDE_LE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_WIDE_BE = re.compile(rb"(?:\x00[\x20-\x7e]){4,}")


def _mask(email: bytes) -> str:
    local, _, domain = email.decode("latin-1").partition("@")
    return f"{local[:1]}…@{domain[:1]}…{domain[domain.rfind('.'):]}" if "." in domain else f"{local[:1]}…@…"


# Every form _mask() can give, from what the "email" pattern matches. The
# sandboxed child (_sandboxed) sends its example back, and one taken over
# could otherwise put text of its own there, shown in the lists and JSON as
# Ensign's.
_MASKED = re.compile(r"[A-Za-z0-9._%+-]…@(?:[A-Za-z0-9-]…\.[A-Za-z0-9-]{1,63}|…)")


def _patterns(you: dict[str, tuple[str, bytes]] | None = None) -> list[tuple[str, str, re.Pattern]]:
    patterns: list[tuple[str, str, re.Pattern]] = []
    for kind, (label, text) in (_you() if you is None else you).items():
        for regex in _whole_word(text):
            patterns.append((kind, label, re.compile(regex)))
    for kind, (regex, label) in _PATTERNS.items():
        patterns.append((kind, label, re.compile(regex)))
    for regex in _PASSWORDS:
        patterns.append(("password", "a password written out", re.compile(regex)))
    return patterns


def check_bytes(data: bytes) -> Result:
    """The same check, on bytes held in memory: a sample cut from a flagged
    file, so hostile like the file itself. Written to a memory file (memfd)
    and handed to the sandboxed child opened read-only, so it can read the
    sample but not change it. Raises OSError (Unchecked) as check() does."""
    fd = os.memfd_create("ensign-sample", os.MFD_CLOEXEC)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        ro = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(fd)
    try:
        return _sandboxed(ro, len(data), None)
    finally:
        os.close(ro)


def check_text_here(data: bytes) -> Result:
    """The same check, in this process, on text Ensign wrote itself (the
    triage report's last safety net). Never for a flagged file's content:
    that's check() and check_bytes(), in the sandbox."""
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
    waited on forever. The size is the opened file's own.

    The file is read in a sandboxed child process (_sandboxed), never in
    this one: a child that can't be sandboxed, is stopped by the sandbox or
    gives no proper answer raises Unchecked, an OSError."""
    import stat

    from .fsutil import _SCAN_OPEN_FLAGS, NotScannable
    fd = os.open(path, _SCAN_OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotScannable(f"{path}: not a regular file when opened")
        return _sandboxed(fd, st.st_size, limit)
    finally:
        os.close(fd)


# Credentials published as examples in documentation, which code and text
# collected from the web is full of: not counted as found, but said
# (Result.examples). Only exact, documented forms.
_JWT_IO_SAMPLE = b"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIy"
# Exact keys only, checked against AWS's documentation: a pattern (anything
# ending in EXAMPLE) would also set aside keys nobody checked. A new documented
# example is counted as found until it's added here.
_AWS_EXAMPLE_KEYS = frozenset({b"AKIAIOSFODNN7EXAMPLE", b"AKIAI44QH8DHBEXAMPLE"})
KNOWN_EXAMPLES = "AWS's documented example access keys, such as AKIAIOSFODNN7EXAMPLE, and jwt.io's sample token"


def _known_example(kind: str, text: bytes) -> bool:
    if kind == "aws-key":
        return text in _AWS_EXAMPLE_KEYS
    if kind == "jwt":       # jwt.io's sample: {"sub": "1234567890", "name": "John Doe", ...}
        parts = text.split(b".")
        return len(parts) > 1 and parts[1].startswith(_JWT_IO_SAMPLE)
    return False


def _check(fh, size: int, limit: int | None, patterns: list | None = None) -> Result:
    from . import filekind
    if patterns is None:
        patterns = _patterns()
    sample: set[int] = set()   # where documentation examples were found
    head = b""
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
        if offset == 0:
            head = chunk[:16]
        data, base = tail + chunk, offset - len(tail)

        def note(kind: str, label: str, at: int, text: bytes) -> None:
            if _known_example(kind, text):
                sample.add(at)
                return
            hits = seen.setdefault(kind, set())
            if at not in hits:   # the same find, seen again through another reading
                hits.add(at)
                labels[kind] = label
                firsts[kind] = min(firsts.get(kind, at), at)
                if kind == "email" and kind not in examples:
                    examples[kind] = _mask(text)
        for kind, label, regex in patterns:
            for m in regex.finditer(data):
                if kind == "password" and not _looks_like_password(m.group("v")):
                    continue
                note(kind, label, base + m.start(), m.group(0))
        # Text stored as UTF-16 (Windows programs, and Qt's own files: KDE's
        # clipboard history is big-endian): read back as plain text, so a
        # credential or an email address in it is found too. (Who you are
        # has whole-word patterns of its own for UTF-16, in both orders: a
        # run read back here can start a character late, which would make
        # "Xname" look like "name".)
        for wide, first in (_WIDE_LE, 0), (_WIDE_BE, 1):
            for run in wide.finditer(data):
                text = run.group(0)[first::2]
                for kind, label, regex in patterns:
                    if kind not in CREDENTIALS and kind != "email":
                        continue
                    for m in regex.finditer(text):
                        if kind == "password" and not _looks_like_password(m.group("v")):
                            continue
                        # At the byte holding the character, so UTF-16LE text,
                        # which also reads as big-endian one byte on, counts once.
                        note(kind, label, base + run.start() + 2 * m.start() + first, m.group(0))
        offset += len(chunk)
        tail = data[-_OVERLAP:]
    result = Result(offset, offset >= size, examples=len(sample),
                    program=filekind.kind(head) in (filekind.PROGRAM, filekind.SCRIPT))
    if result.whole and not fh.read(1):   # nothing more: what was read is the whole file
        result.sha256 = digest.hexdigest()
    order = ["private-key", "password", "aws-key", "github-token", "slack-token", "google-key", "jwt",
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


def masked(data: bytes) -> bytes:
    """data with every credential this check finds cut to its first four
    characters and an ellipsis ("ghp_…"; a password written out keeps its
    name: "DB_PASSWORD=…"), and email addresses masked as the lists mask
    them ("a…@m….org"). For showing a line of a file that holds one."""
    spans = []
    for kind, _label, regex in _patterns():
        if kind not in CREDENTIALS and kind not in MAYBE_PUBLIC and kind != "email":
            continue
        for m in regex.finditer(data):
            if kind == "password":
                value = m.group("v")
                if _looks_like_password(value):   # without what ends the value: "...=x;" keeps its ";"
                    end = m.start("v") + len(value.rstrip(b"\"';,.:()]"))
                    spans.append((m.start("v"), end, "…".encode()))
            elif kind == "email":
                spans.append((m.start(), m.end(), _mask(m.group(0)).encode()))
            else:
                spans.append((m.start(), m.end(), m.group(0)[:4] + "…".encode()))
    out, last = [], 0
    for start, end, shown_as in sorted(spans):
        if start < last:
            continue
        out += [data[last:start], shown_as]
        last = end
    out.append(data[last:])
    return b"".join(out)


def advice(kind: str) -> str:
    """What to do about a credential of this kind, found in a file."""
    if kind == "password":
        return ("anyone who has this file can read it. Change it wherever it's used, then remove "
                "it from the file.")
    return "anyone who has this file can use it. Revoke it where it was issued, then remove it from the file."


@dataclass
class Notice:
    """What the lists say about personal information in a file."""
    loud: bool                  # a credential or something of yours: the red block
    lines: list[str]            # plain text, one sentence or list each


# A data file at least this large gets a line saying its credentials may be
# other people's (warning()): a corpus of code or collected text holds many.
# 10 MiB is a judgment call, not a measurement: well above typical config and
# source files, well below a corpus. It only decides whether that line is
# shown; nothing is hidden, and every finding is still listed.
LARGE_DATA = 10 * 1024 * 1024


def warning(result: Result | None, public: str | None = None, nature: str | None = None) -> Notice | None:
    """The warning for a file in the infected or allowed list, or None.
    public: who shipped exactly this content ("Steam", "the package
    manager"), when the check read that same content: then email addresses
    in it are public, not yours, and only mentioned. A credential or your
    own details are never played down. nature: what makes the file
    personal by what it is (bynature.what), whatever was found in it: then
    it's the red block, that first. result None: the contents couldn't be
    checked."""
    from . import bynature
    if nature is not None and (result is None or not result.keep_private()):
        lines = [bynature.line(nature)]
        if result is not None and result.found:
            lines.append(f"Also: {result.summary()}.")
        lines.append("Don't upload or submit this file anywhere: ensign-scan report fp and report malware "
                     "refuse it. report triage can still describe the detection, without the file.")
        return Notice(True, lines)
    if result is None or not result.found:
        return None
    lines = [bynature.line(nature)] if nature is not None else []
    if result.credentials() and not result.program and result.checked >= LARGE_DATA:
        from .fsutil import human_size
        lines.append(f"A large data file ({human_size(result.checked)}), not a program: credentials "
                     f"and addresses in it may be other people's, such as examples in code or "
                     f"collected text. The ones to change or revoke are yours; all are listed below.")
    for f in result.credentials():
        times = f"{f.count:,} times" if f.count > 1 else "once"
        lines.append(f"{f.label[0].upper()}{f.label[1:]} ({times}): {advice(f.kind)}")
    if result.yours():
        lines.append(f"Yours: {result.summary(YOURS)}.")
    if result.examples and result.credentials():
        n = result.examples
        lines.append(f"Not counted: {n:,} well-known documentation example{'s' if n != 1 else ''} "
                     f"({KNOWN_EXAMPLES}).")
    loud = bool(lines)
    for f in result.maybe_public():
        times = f"{f.count:,} times" if f.count > 1 else "once"
        lines.append(f"{'Also: ' if loud else 'Has '}{f.label} ({times}). Those are often meant to be public "
                     f"(browsers and apps carry them, limited to their owner's use); if it's one of "
                     f"yours, check its restrictions in Google Cloud's console.")
    emails = [f for f in result.found if f.kind == "email"]
    if emails and not loud:
        what, one = emails[0].label, emails[0].count == 1
        if public:
            lines.append(f"Has {what}. It's exactly what {public} shipped, so "
                         f"{'it is' if one else 'they are'} public, not yours.")
        else:
            lines.append(f"Has {what}. {'It' if one else 'They'} may not be yours (programs carry "
                         f"their authors'); look before uploading or submitting it anywhere.")
    if not loud:
        return Notice(False, lines)
    if emails:
        lines.append(f"Also: {emails[0].label}.")
    lines.append("Don't upload or submit this file anywhere: ensign-scan report fp and report malware "
                     "refuse it. report triage can still describe the detection, without the file.")
    return Notice(True, lines)


class Checks:
    """check() for every file a listing will show, started at once, so the
    list can print in order while later files are checked side by side.

    * Up to `workers` files at a time (the run's own limit: Scanner.workers,
      from max_workers and cpu_share). The search is pure Python and holds
      the GIL, and every check runs in a sandboxed child process anyway
      (check()), so the threads here only wait on those. Every file is still
      read whole, however large.
    * Identical content is checked once. Only files that share a size with
      another file in the list can be identical, so only those are hashed
      first, now, from the file itself (never from a stored hash, which may
      be stale); one check per hash, its result reused.
    * With one worker, one child at a time. A child that fails gives
      "couldn't be checked" (Unchecked), never a check in this process: that
      would read the same hostile file with no sandbox.

    Each check reads in fixed-size chunks, so a worker's memory stays small
    however large the file: the CPU limit is the only one needed."""

    def __init__(self, paths: list[str], workers: int = 1):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Lock
        self._workers = max(1, workers)
        self._lock = Lock()
        self._by_hash: dict[str, object] = {}
        sizes: dict[int, int] = {}
        size_of: dict[str, int] = {}
        for p in dict.fromkeys(paths):
            try:
                size_of[p] = os.lstat(p).st_size
            except OSError:
                continue
            sizes[size_of[p]] = sizes.get(size_of[p], 0) + 1
        self._shared_size = {p for p, n in size_of.items() if sizes[n] > 1}
        self._pool = ThreadPoolExecutor(max_workers=self._workers, thread_name_prefix="personal")
        self._futures = {p: self._pool.submit(self._one, p) for p in dict.fromkeys(paths)}

    def result(self, path: str) -> Result:
        """The check for `path` (waiting for it if needed). Raises OSError
        as check() does. A path the listing didn't announce is checked now."""
        fut = self._futures.get(path)
        return fut.result() if fut is not None else check(Path(path))

    def close(self) -> None:
        self._pool.shutdown(wait=True, cancel_futures=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _one(self, path: str) -> Result:
        if path not in self._shared_size:
            return self._check(path)
        from concurrent.futures import Future
        digest = _hash_now(path)
        with self._lock:
            fut = self._by_hash.get(digest)
            owner = fut is None
            if owner:   # this thread checks it; any copy waits for the result
                fut = self._by_hash[digest] = Future()
        if owner:
            try:
                fut.set_result(self._check(path))
            except BaseException as exc:   # handed to every copy, then raised here too
                fut.set_exception(exc)
        return fut.result()

    def _check(self, path: str) -> Result:
        return check(Path(path))


def _hash_now(path: str) -> str:
    """SHA-256 of the file as it is now, opened as check() opens it."""
    import stat

    from .fsutil import _SCAN_OPEN_FLAGS, NotScannable, sha256_fd
    fd = os.open(path, _SCAN_OPEN_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotScannable(f"{path}: not a regular file when opened")
        return sha256_fd(fd)
    finally:
        os.close(fd)


class Unchecked(OSError):
    """The check couldn't be done: why, in a few words, for the lists
    ("the sandbox stopped the check: ..."). An OSError, as an unreadable
    file is, so every caller already says "couldn't be checked"."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# The child's answer, and its stderr kept: a child writing more is broken
# or taken over, and mustn't fill Ensign's memory.
_REPLY_SIZE = 65536
_READ_ERROR = 3   # the child couldn't read the file; it writes the errno only
_CHECK_ERROR = 4  # the check raised something else; it writes the error's name only

# The child scanning now, while check() waits (tests look at its /proc).
_running = None


def _set_running(proc) -> None:
    global _running
    _running = proc


def _child_argv(fd: int) -> list[str]:
    import sys
    package_parent = str(Path(__file__).resolve().parent.parent)
    code = ("import sys; sys.path.insert(0, sys.argv[1]); "
            "from ensign_scan.personal import _child_main; _child_main(int(sys.argv[2]))")
    return [sys.executable, "-I", "-c", code, package_parent, str(fd)]


def _sandboxed(fd: int, size: int, limit: int | None) -> Result:
    """_check() on the open file `fd` (`size` bytes, as opened), in a child
    that locks itself down (sandbox.lock_down_reader) before reading it.

    What identifies you is worked out here and sent, with the sizes the
    check reads in: the child never looks anything up. Its answer is hostile
    too (a child taken over writes it), so it's checked field by field, and
    the labels shown are this process's own, never the child's. The one
    thing it can't be stopped from is lying: a child taken over can answer
    "nothing found". The sandbox keeps that the only harm it can do."""
    import json
    import signal

    from . import childproc, sandbox
    you = _you()
    header = {"you": {k: [label, text.hex()] for k, (label, text) in you.items()},
              "size": size, "limit": limit, "chunk": _CHUNK, "overlap": _OVERLAP}
    code, reply, tail = childproc.run(_child_argv(fd), [fd], "personal-information check",
                                      reply_limit=_REPLY_SIZE,
                                      feed=[json.dumps(header).encode() + b"\n"],
                                      started=_set_running)
    if code == _READ_ERROR:
        try:
            errno = int(reply.strip() or b"0")
        except ValueError:
            errno = 0
        raise Unchecked(f"it couldn't be read ({os.strerror(errno) if errno > 0 else 'unknown error'})")
    if code == _CHECK_ERROR:
        said = childproc.last_line(tail).removeprefix("ensign check: ")
        name = said if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,80}", said) else "an unknown error"
        raise Unchecked(f"the check failed with an error ({name}): a bug in Ensign or Python, "
                        f"not the sandbox stopping it")
    if code == -signal.SIGSYS:
        raise Unchecked("the sandbox stopped the check: it made a system call reading a file never "
                        "needs. The file may have been made to attack it, or an update needs a new "
                        "system call (sudo journalctl -k -g type=1326 names it)")
    if code == sandbox.FAILED:
        reason = childproc.last_line(tail).removeprefix("ensign sandbox: ")
        reason = reason.removesuffix("; the personal-information check was not run")
        raise Unchecked(f"the check couldn't be sandboxed, so it wasn't run: {childproc.said(reason)}")
    name = childproc.stopped_by(code)
    if name is not None:
        raise Unchecked(f"the check was stopped by {name}")
    if code != 0:
        raise Unchecked(f"the check ended unexpectedly (exit code {code})")
    if len(reply) > _REPLY_SIZE:
        raise Unchecked("the check's answer was too long to be one")
    try:
        return _from_child(json.loads(reply), you, size, limit)
    except Exception as exc:
        # Anything at all: a child taken over chooses its answer, and one
        # nested deep enough makes the parser raise RecursionError, not
        # ValueError. Let through, it would stop the infected list here.
        raise Unchecked(f"the check's answer wasn't a proper one ({type(exc).__name__})") from None


def _from_child(data, you: dict[str, tuple[str, bytes]], size: int, limit: int | None) -> Result:
    """The child's answer, checked field by field, with this process's own
    labels. Raises ValueError, TypeError or KeyError on anything off."""
    def whole_number(v):
        if type(v) is not int or v < 0:
            raise ValueError("not a count")
        return v
    if type(data) is not dict or type(data["whole"]) is not bool or type(data["program"]) is not bool:
        raise ValueError("not an answer")
    checked = whole_number(data["checked"])
    sha = data["sha256"]
    if sha is not None and (type(sha) is not str or not re.fullmatch(r"[0-9a-f]{64}", sha)):
        raise ValueError("not a hash")
    labels = {kind: label for kind, (label, _) in you.items()}
    labels.update({kind: label for kind, (_, label) in _PATTERNS.items()})
    labels["password"] = "a password written out"
    found = []
    for f in data["found"]:
        kind, count, example = f["kind"], whole_number(f["count"]), f["example"]
        if kind not in labels or count == 0:
            raise ValueError("not a kind found")
        if kind == "email":
            if type(example) is not str or not _MASKED.fullmatch(example):
                raise ValueError("not an example")
            label = (f"{count:,} email addresses, such as {example}" if count > 1
                     else f"an email address ({example})")
        else:
            example, label = None, labels[kind]
        found.append(Found(kind, label, count, whole_number(f["first"]), example))
    stop = size if limit is None else min(size, limit)
    result = Result(checked, data["whole"], found, examples=whole_number(data["examples"]),
                    program=data["program"], sha256=sha)
    if checked > stop or result.whole != (checked >= size) or (sha is not None and not result.whole):
        raise ValueError("not what was read")
    if not result.whole:
        from .fsutil import human_size
        result.note = f"Only the first {human_size(stop)} of {human_size(size)} were checked."
    return result


def _child_main(fd: int) -> None:
    """The child's side of _sandboxed(): read what identifies you and the
    sizes from stdin, lock down, check the open file `fd`, write the answer
    on stdout, exit. After the lockdown only os-level calls on descriptors
    it already holds are used: nothing that names a file is allowed."""
    import json
    import sys
    from dataclasses import asdict

    from . import childproc, filekind, fsutil, sandbox  # noqa: F401 (every import the check makes, now)
    childproc.no_core_dumps()
    header = json.loads(sys.stdin.buffer.readline())
    you = {k: (label, bytes.fromhex(text)) for k, (label, text) in header["you"].items()}
    patterns = _patterns(you)
    global _CHUNK, _OVERLAP
    _CHUNK, _OVERLAP = int(header["chunk"]), int(header["overlap"])
    size, limit = int(header["size"]), header["limit"]

    class Reader:
        def read(self, n: int) -> bytes:
            return os.read(fd, n)

    sandbox.lock_down_reader()   # ends this process if it can't be applied
    # From here, an uncaught error would make Python print a traceback, and
    # printing one opens the source file: a call the sandbox ends the
    # process for, so a plain bug would look like the sandbox stopping a
    # hostile file. Every error is caught and named instead.
    try:
        try:
            answer = json.dumps(asdict(_check(Reader(), size, limit, patterns))).encode()
        except OSError as exc:
            childproc.write_all(1, str(exc.errno or 0).encode())
            os._exit(_READ_ERROR)
        except BaseException as exc:
            childproc.write_all(2, f"ensign check: {type(exc).__name__}\n".encode())
            os._exit(_CHECK_ERROR)
        childproc.write_all(1, answer)
    except BaseException:
        os._exit(_CHECK_ERROR)
    os._exit(0)


def why_unchecked(exc: OSError) -> str:
    """Why a file couldn't be checked, in a few words: the reason only,
    never the path (the file's own, hostile name)."""
    from .fsutil import NotScannable
    if isinstance(exc, Unchecked):
        return exc.reason
    if isinstance(exc, NotScannable):
        return "it isn't a regular file now"
    return f"it couldn't be opened ({exc.strerror or type(exc).__name__})"


def list_warning(path: str, public: str | None = None, digest: str | None = None,
                 checks: Checks | None = None) -> Notice | None:
    """warning() for the file at `path`, checked whole, however large, and
    what it is (bynature). A file that can't be read is said to be personal
    by what it is, if it is, and nothing is claimed about its contents.
    public counts only when what was read is `digest`, the content whoever
    shipped it vouches for. checks: the listing's checks, already running."""
    from . import bynature
    nature = bynature.what(path)
    try:
        found = checks.result(path) if checks is not None else check(Path(path))
    except OSError as exc:
        # Said, never left silent: in the lists, no note reads as "checked,
        # nothing found". The reason only: the path is the file's own,
        # hostile name, and the list shows it already.
        unchecked = f"Not checked for personal information: {why_unchecked(exc)}."
        if nature:
            notice = warning(None, nature=nature)
            notice.lines.insert(1, unchecked)
            return notice
        return Notice(False, [unchecked])
    if public and (digest is None or found.sha256 != digest):
        public = None
    return warning(found, public, nature)

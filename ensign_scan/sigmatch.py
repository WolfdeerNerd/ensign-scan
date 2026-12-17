"""Which signature flagged a file, what it says, and where in the file it matched.

ClamAV says *which* signature flagged a file, never *where*. Triage looks
the signature up in ClamAV's own databases, decodes it, and searches the
file for it, so you can see the bytes that set it off.

Every kind ClamAV uses is handled, as far as it honestly can be:

- byte patterns (.ndb) and logical signatures (.ldb): each part is
  searched for, with its modifiers (case-insensitive, wide, fullword) and
  PCRE parts, and the logical expression is evaluated on what was found;
- whole-file hashes (.hdb, .hsb): checked against the file's own hashes;
- PE section hashes (.mdb, .msb): each section of the executable is
  hashed, and the matching one named;
- YARA rules shipped in the databases: run as they are;
- the rest (bytecode, icons, certificates, import tables, archive
  metadata, phishing URLs, ClamAV's built-in heuristics) can't be pointed
  at in the file's bytes, and the answer says so.

All searching is on the raw file. ClamAV also matches what it unpacks or
normalises first: files inside an archive, a packed program after
unpacking, HTML and text with whitespace and case evened out. A part found
nowhere in the raw file is reported as such, with that likely reason, and
never as a mismatch.

The search uses yara-x (installed with Ensign), which runs in linear time
and can't be stalled by a pathological pattern. Without it, byte patterns
are searched with Python's re in files up to 64 MiB, and the answer says
what was skipped.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import tarfile
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from . import bigrules, sigsearch, yarachild, yaraengine
from .clamd import database_problem
from .fsutil import NotScannable, changed_since_open, open_for_scan

log = logging.getLogger(__name__)

# yara-x records at most this many matches of one pattern (a memory guard;
# the sweep's YARA pass uses the same one, set explicitly in both). A rule
# still matches past it; only the count and the offsets of later matches
# are lost, and Ensign says so (Part.capped).
YARA_MATCH_CAP = yaraengine.MATCH_CAP

# Without yara-x: the largest file searched with Python's re.
_RE_LIMIT = 64 * 2**20
# Seconds. A search for one part that takes longer than this is logged
# with how long it took. It is never stopped: a slow search still gets its answer.
SLOW_SEARCH = 60
# Matches kept per part, and shown.
MAX_MATCHES = 20
SHOWN_MATCHES = 3

# Database member suffix -> what kind of signature it holds.
KINDS = {
    ".ndb": "byte pattern", ".ndu": "byte pattern (PUA)",
    ".ldb": "logical", ".ldu": "logical (PUA)", ".idb": "icon",
    ".hdb": "file hash", ".hsb": "file hash", ".hdu": "file hash (PUA)", ".hsu": "file hash (PUA)",
    ".mdb": "PE section hash", ".msb": "PE section hash", ".mdu": "PE section hash (PUA)",
    ".msu": "PE section hash (PUA)", ".imp": "PE import table hash",
    ".cdb": "archive metadata", ".cbc": "bytecode", ".crb": "certificate",
    ".pdb": "phishing", ".wdb": "phishing", ".gdb": "phishing",
    ".yar": "YARA", ".yara": "YARA",
}
_SEARCHED = tuple(KINDS)

# ClamAV target types (where in a file a pattern applies).
TARGETS = {
    "0": "any file", "1": "Windows executables (PE)", "2": "OLE2 documents",
    "3": "HTML (normalised)", "4": "email", "5": "graphics", "6": "Linux executables (ELF)",
    "7": "text (normalised)", "8": "(unused)", "9": "Mach-O executables", "10": "PDF",
    "11": "Flash", "12": "Java class files",
}
# Targets ClamAV matches against a normalised copy, not the raw bytes.
_NORMALISED = {"3", "4", "7"}

NOT_IN_RAW = ("Not found in the file's raw bytes. ClamAV also matches what it unpacks or "
              "normalises first (a file inside an archive, a packed program, HTML or text), "
              "which is the likely reason.")


@dataclass
class Match:
    offset: int
    length: int
    preview: str = ""      # a few bytes from the match, hex and printable text


@dataclass
class Part:
    index: int | None      # subsignature number in a logical signature
    kind: str              # bytes, pcre, hash, section, yara, byte-compare, macro, fuzzy-image
    shown: str             # the part, decoded
    position: str | None = None    # where ClamAV requires it ("any", "byte 0", "EP+0", ...)
    modifiers: str | None = None
    searched: bool = False
    matches: list[Match] = field(default_factory=list)
    total: int = 0         # matches found, including past MAX_MATCHES
    note: str | None = None
    # yara-x stopped recording matches at YARA_MATCH_CAP: `total` is a
    # lower bound, and a match past it (and its position) wasn't seen.
    capped: bool = False
    # What searching needs (the pattern, hash, rule...), never shown.
    raw: dict = field(default_factory=dict, repr=False)


@dataclass
class Signature:
    name: str
    found: bool                    # it's in the databases
    kind: str | None = None
    database: str | None = None    # "daily.cvd/daily.ldb"
    target: str | None = None
    expression: str | None = None  # a logical signature's expression
    holds: bool | None = None      # the expression, evaluated on the raw file
    parts: list[Part] = field(default_factory=list)
    note: str | None = None


# ----------------------------------------------------------------------
# Finding the signature
# ----------------------------------------------------------------------

_cache: dict[tuple[str, str], list[tuple[str, str, bool]]] = {}


_CHUNK = 16 * 2**20


def _naming(stream, needle: bytes, name: str) -> list[str]:
    """The lines of a database member that name `name`, read in chunks:
    a member can be hundreds of MB (main.cvd holds millions of hashes)."""
    found, carry = [], b""
    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        data = carry + chunk
        cut = data.rfind(b"\n") + 1   # whole lines now; the rest waits for the next chunk
        whole, carry = data[:cut], data[cut:]
        found += _lines_in(whole, needle, name)
    return found + _lines_in(carry, needle, name)


def _lines_in(data: bytes, needle: bytes, name: str) -> list[str]:
    lines, at = [], data.find(needle)
    while at >= 0:
        start = data.rfind(b"\n", 0, at) + 1
        stop = data.find(b"\n", at)
        stop = len(data) if stop < 0 else stop
        line = data[start:stop].decode("latin-1")
        if name in re.split(r"[:;]", line) and line not in lines:
            lines.append(line)
        at = data.find(needle, stop)
    return lines


def _lines_naming(db_dir: Path, name: str) -> list[tuple[str, str, bool]]:
    """(database, line, signed) for every signature naming `name`. For a
    YARA or bytecode database, the whole text stands in for the line."""
    import tarfile
    key = (bigrules.fingerprint(db_dir), name)
    if key in _cache:
        return _cache[key]
    needle = name.encode("latin-1", "replace")
    # ClamAV reports a YARA rule's match as YARA.<rule name>; the rule's
    # text only has the rule's own name.
    rule_needle = name.removeprefix("YARA.").encode("latin-1", "replace")
    found: list[tuple[str, str, bool]] = []

    def member(fname: str, stream, container: str | None) -> None:
        source = f"{container}/{fname}" if container else fname
        if fname.endswith((".yar", ".yara", ".cbc")):
            data = stream.read()
            if needle in data or (fname.endswith((".yar", ".yara")) and rule_needle in data):
                found.append((source, data.decode("latin-1"), container is not None))
            return
        found.extend((source, line, container is not None) for line in _naming(stream, needle, name))

    for path in bigrules.database_files(db_dir, (".cvd", ".cld", *_SEARCHED)):
        if path.suffix.lower() in (".cvd", ".cld"):
            with open(path, "rb") as fh:
                fh.seek(512)
                with tarfile.open(fileobj=fh, mode="r|*") as tar:
                    for entry in tar:
                        if entry.isfile() and entry.name.endswith(_SEARCHED):
                            member(Path(entry.name).name, tar.extractfile(entry), path.name)
        elif path.name.endswith(_SEARCHED):
            with open(path, "rb") as fh:
                member(path.name, fh, None)
    _cache[key] = found
    return found


def find(db_dir: Path, reported: str) -> Signature:
    """The signature ClamAV reported as `reported`, looked up in db_dir."""
    name = reported[:-len(".UNOFFICIAL")] if reported.endswith(".UNOFFICIAL") else reported
    # Read only if the scan would load it: a folder anyone but root (and
    # ClamAV's own accounts) could change could make the signature say anything.
    why = database_problem(str(db_dir))
    if why:
        return Signature(reported, False, note=f"ClamAV's signature folder isn't safe to read ({why}), "
                                                f"so the signature wasn't looked up.")
    try:
        lines = _lines_naming(db_dir, name)
    except (OSError, EOFError, tarfile.TarError, zlib.error) as exc:   # missing, unreadable or damaged
        return Signature(reported, False, note=f"ClamAV's databases couldn't be read ({exc}).")
    # A reported name ending in .UNOFFICIAL comes from an unsigned database,
    # and only such a line can be it; without it, only a signed one.
    official = not reported.endswith(".UNOFFICIAL")
    lines = [entry for entry in lines if entry[2] == official] or lines
    if not lines:
        if name.startswith("Heuristics."):
            return Signature(reported, False, "built-in heuristic",
                             note="One of ClamAV's built-in checks, not a signature in its databases: "
                                  "it looks at how a file is built, so there are no bytes to point to.")
        return Signature(reported, False, note="Not in ClamAV's current databases. It may have been "
                                               "removed or renamed since the scan.")
    database, line, _signed = lines[0]
    return _decode(reported, name, database, Path(database).suffix.lower(), line)


# ----------------------------------------------------------------------
# Decoding
# ----------------------------------------------------------------------

def _decode(reported: str, name: str, database: str, suffix: str, text: str) -> Signature:
    sig = Signature(reported, True, KINDS.get(suffix, suffix), database)
    if suffix in (".ndb", ".ndu"):
        f = text.split(":")
        if len(f) >= 4:
            sig.target = TARGETS.get(f[1], f"type {f[1]}")
            sig.parts.append(Part(None, "bytes", _shown_hex(f[3]), _position(f[2]),
                                  raw={"pattern": f[3]}))
            if f[1] in _NORMALISED:
                sig.note = (f"ClamAV matches this in a normalised copy of {TARGETS[f[1]]}, so the raw "
                            f"bytes may differ.")
    elif suffix in (".ldb", ".ldu", ".idb"):
        f = text.split(";")
        if suffix == ".idb" or len(f) < 4:
            sig.note = "An icon signature: it matches the picture an executable shows, not its bytes."
            return sig
        target = dict(kv.split(":", 1) for kv in f[1].split(",") if ":" in kv).get("Target")
        sig.target = TARGETS.get(target, f"type {target}") if target else None
        sig.expression = f[2]
        for idx, sub in enumerate(f[3:]):
            sig.parts.append(_subsig(idx, sub))
        if target in _NORMALISED:
            sig.note = (f"ClamAV matches this in a normalised copy of {TARGETS[target]}, so the raw "
                        f"bytes may differ.")
    elif suffix in (".hdb", ".hsb", ".hdu", ".hsu"):
        f = text.split(":")
        algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(len(f[0]), "hash")
        size = "any size" if f[1] == "*" else f"{f[1]} bytes"
        sig.parts.append(Part(None, "hash", f"{algo} {f[0].lower()} ({size})", "whole file",
                              raw={"hash": f[0].lower()}))
    elif suffix in (".mdb", ".msb", ".mdu", ".msu"):
        f = text.split(":")
        algo = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(len(f[1]), "hash")
        size = "any size" if f[0] == "*" else f"{f[0]} bytes"
        sig.parts.append(Part(None, "section", f"a PE section whose {algo} is {f[1].lower()} ({size})",
                              raw={"hash": f[1].lower(), "size": f[0]}))
    elif suffix in (".yar", ".yara"):
        rule = _yara_rule(text, name)
        if rule is None:
            sig.note = "A YARA rule in ClamAV's databases, but its text couldn't be picked out."
        else:
            sig.parts.append(Part(None, "yara", rule if len(rule) < 400 else rule[:400] + " …",
                                  raw={"rule": rule}))
    elif suffix == ".imp":
        sig.note = ("A hash of the executable's import table (the functions it uses from other "
                    "libraries). It describes how the program is built, so there are no bytes to "
                    "point to.")
    elif suffix == ".cdb":
        sig.note = ("Matches the metadata of a file inside an archive (its name, size or "
                    "compression), not bytes in the file itself.")
    elif suffix == ".cbc":
        sig.note = ("A bytecode signature: a small program ClamAV runs on the file. What it checks "
                    "is in its code, so Ensign can't point to the bytes it matched.")
    elif suffix == ".crb":
        sig.note = "Matches the certificate an executable is signed with, not bytes in it."
    else:
        sig.note = "A phishing signature for links in email and web pages."
    return sig


def _subsig(idx: int, sub: str) -> Part:
    """One subsignature of a logical signature."""
    if sub.startswith("fuzzy_img#"):
        return Part(idx, "fuzzy-image", sub, note="Matches an image by how it looks; there are no "
                                                  "exact bytes to point to.")
    if sub.startswith("${") or re.match(r"^\$\{\d*-\d*\}\d+\$", sub):
        return Part(idx, "macro", sub, note="A macro that refers to another group of signatures; "
                                            "not searched.")
    # ClamAV's byte compare: N(>>offset#options#comparisons), or << for an
    # offset before part N's match. A hex pattern can start with digits and
    # an alternation too ("3030(31|32)"), so the operator and # decide.
    if re.match(r"^\d+\((?:>>|<<)\d+#", sub):
        return Part(idx, "byte-compare", sub, note="Compares bytes found by another part with a "
                                                   "value; not searched on its own.")
    position = None
    body, modifiers = sub, None
    # A PCRE part first: its regular expression can hold "::" of its own.
    pcre = re.match(r"^(?:([^/:]*):)?([^/]*)/(.*)/([a-zA-Z]*)$", body)
    if pcre is None and "::" in body:
        body, modifiers = body.split("::", 1)
    if pcre and not re.fullmatch(r"[0-9a-fA-F?*{}\[\]()|!\-]+", body.split(":")[-1]):
        offset, trigger, regex, flags = pcre.groups()
        part = Part(idx, "pcre", f"/{regex}/{flags}", _position(offset) if offset else "any",
                    flags or None, raw={"pcre": regex, "flags": flags})
        if trigger:
            part.note = f"Only checked by ClamAV when parts {trigger} match."
        return part
    if ":" in body:
        position, body = body.split(":", 1)
    return Part(idx, "bytes", _shown_hex(body), _position(position) if position else "any", modifiers,
                raw={"pattern": body})


def _position(offset: str | None) -> str:
    if offset is None or offset == "*":
        return "any"
    if offset.isdigit():
        return f"byte {offset}"
    m = re.fullmatch(r"(\d+),(\d+)", offset)
    if m:
        return f"bytes {m[1]} to {int(m[1]) + int(m[2])}"
    return offset   # EOF-n, EP+n, Sx+n, SL+n, VI, ... as ClamAV writes them


def _shown_hex(pattern: str) -> str:
    """A hex pattern, with its fixed runs also shown as text where printable."""
    texts = []
    for run in re.findall(r"(?:[0-9a-fA-F]{2}){4,}", pattern):
        data = bytes.fromhex(run)
        if all(32 <= b < 127 for b in data):
            texts.append(data.decode("ascii"))
    shown = pattern if len(pattern) <= 160 else pattern[:160] + " …"
    if texts:
        shown += "  (text: " + ", ".join(repr(t) for t in texts[:3]) + ")"
    return shown


def _yara_rule(text: str, name: str) -> str | None:
    short = name.removeprefix("YARA.").split(".")[-1]
    m = re.search(rf"rule\s+({re.escape(name)}|{re.escape(short)})\b[^{{]*\{{", text)
    if m is None:
        return None
    depth, i = 0, m.end() - 1
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():i + 1]
        i += 1
    return None


# ----------------------------------------------------------------------
# Hex patterns as regular expressions
# ----------------------------------------------------------------------

class Untranslatable(Exception):
    pass


def to_regex(pattern: str) -> str:
    """A ClamAV hex pattern as a regular expression over bytes, in syntax
    both yara-x and Python's re accept (with dot matching any byte)."""
    out, i, n = [], 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            out.append(".*?")
            i += 1
        elif ch in "{[":
            close = "}" if ch == "{" else "]"
            end = pattern.find(close, i)
            if end < 0:
                raise Untranslatable("an unclosed gap")
            lo, hi = _range(pattern[i + 1:end])
            out.append(f".{{{lo}}}" if lo == hi else f".{{{lo},{'' if hi is None else hi}}}")
            i = end + 1
        elif ch == "!" and pattern[i + 1:i + 2] == "(":
            end = _close(pattern, i + 1)
            alts = pattern[i + 2:end].split("|")
            if not all(re.fullmatch(r"[0-9a-fA-F]{2}", a) for a in alts):
                raise Untranslatable("a negated alternative of more than single bytes")
            out.append("[^" + "".join(f"\\x{a.lower()}" for a in alts) + "]")
            i = end + 1
        elif ch == "(":
            end = _close(pattern, i)
            inner = pattern[i + 1:end]
            if inner == "B":
                out.append(r"\b")
            elif inner == "W":
                out.append("[^0-9A-Za-z]")
            elif inner == "L":
                out.append(r"(\x0d\x0a|\x0a|\x0d)")
            else:
                out.append("(" + "|".join(to_regex(a) for a in _alternatives(inner)) + ")")
            i = end + 1
        elif re.match(r"[0-9a-fA-F?]{2}", pattern[i:i + 2]):
            out.append(_byte(pattern[i:i + 2]))
            i += 2
        else:
            raise Untranslatable(f"an unknown token at {pattern[i:i + 8]!r}")
    return "".join(out)


def _byte(pair: str) -> str:
    hi, lo = pair[0].lower(), pair[1].lower()
    if hi == "?" and lo == "?":
        return "."
    if hi == "?":
        return "[" + "".join(f"\\x{h:x}{lo}" for h in range(16)) + "]"
    if lo == "?":
        return f"[\\x{hi}0-\\x{hi}f]"
    return f"\\x{hi}{lo}"


def _range(text: str) -> tuple[int, int | None]:
    if "-" not in text:
        return int(text), int(text)
    lo, hi = text.split("-", 1)
    return (int(lo) if lo else 0), (int(hi) if hi else None)


def _close(pattern: str, start: int) -> int:
    depth = 0
    for i in range(start, len(pattern)):
        if pattern[i] == "(":
            depth += 1
        elif pattern[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    raise Untranslatable("an unclosed alternative")


def _alternatives(inner: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in inner:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


class NotLinear(Exception):
    """A pattern Python's re can't be trusted to search in linear time."""


# A gap of any length inside an alternative, or a "*".
_OPEN_GAP = re.compile(r"\*|[{\[]\d*-[}\]]")


def segments(pattern: str) -> tuple[list[str], list[tuple[bool, int]]]:
    """`pattern` split at its gaps of any length ("*" and "{n-}"), as the
    regular expressions of the pieces between them, and the gaps: (greedy,
    least) for each. "*" becomes "`.*?`" (lazy, any number of bytes) and
    "{n-}" becomes "`.{n,}`" (greedy, at least n) in to_regex; every other
    gap is bounded and stays inside a piece. Each piece has a bounded
    length, so searching for one is linear in the data. Raises NotLinear
    for a gap of any length inside an alternative, which can't be split
    there, and for a word boundary ("(B)") at the end of a piece followed
    by another: the search below ends a piece's data where the next one
    must start, and a boundary there would be judged against that end."""
    pieces, gaps, cur, i, n = [], [], [], 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            pieces.append("".join(cur))
            cur = []
            gaps.append((False, 0))
            i += 1
        elif ch in "{[":
            end = pattern.find("}" if ch == "{" else "]", i)
            if end < 0:
                raise Untranslatable("an unclosed gap")
            lo, hi = _range(pattern[i + 1:end])
            if hi is None:
                pieces.append("".join(cur))
                cur = []
                gaps.append((True, lo))
            else:
                cur.append(pattern[i:end + 1])
            i = end + 1
        elif ch == "(" or (ch == "!" and pattern[i + 1:i + 2] == "("):
            start = i + (ch == "!")
            end = _close(pattern, start)
            if _OPEN_GAP.search(pattern[start + 1:end]):
                raise NotLinear("a gap of any length inside an alternative")
            cur.append(pattern[i:end + 1])
            i = end + 1
        else:
            cur.append(pattern[i:i + 2])
            i += 2
    pieces.append("".join(cur))
    regexes = [to_regex(piece) for piece in pieces]
    if any(r"\b" in r for r in regexes[:-1]):
        raise NotLinear("a word boundary before a gap of any length")
    return regexes, gaps


# How far back each step of _rightmost looks. Any size gives the same
# answer; a step this size makes few calls even over 64 MiB, and a piece
# that's found near the end is found after reading little.
_BACK = 2**20


def _rightmost(piece: re.Pattern, data: bytes, bound: int) -> int | None:
    """The last position where `piece` matches, ending by `bound`, or None.
    A forward search first rules out a piece that isn't there at all (the
    usual case in a file built to be slow); then it looks back from `bound`
    a window at a time until it finds one. Both are linear in the data."""
    if piece.search(data, 0, bound) is None:
        return None
    ahead = re.compile(b"(?=" + piece.pattern + b")", piece.flags)
    hi = bound
    while True:
        lo = max(0, hi - _BACK)
        last = None
        for m in ahead.finditer(data, lo, bound):
            if m.start() > hi:
                break
            last = m.start()
        if last is not None:
            return last
        if lo == 0:
            return None
        hi = lo - 1


def find_all(pattern: str, data: bytes, flags: int = 0) -> list[tuple[int, int]]:
    """Every match of `pattern` (a ClamAV hex pattern) in `data`, as
    (offset, length): the same matches as re.finditer gives for
    to_regex(pattern), in time linear in len(data) times the number of
    pieces. finditer on the whole regex rescans to the end of the data
    from every start when a gap of any length is followed by bytes that
    never come, which a file can be built to do.

    How: whether the rest of the pattern can still match after a position
    only goes from yes to no as the position grows. So, from the last
    piece back, `latest[k]` is the last place piece k can start with the
    rest still matching, and `ends[k]` the furthest a match of piece k may
    end for the rest to fit. re's backtracking then comes down to: the
    first piece at its leftmost place ending by ends[0]; after a lazy gap,
    the next piece at its leftmost place from there; after a greedy one, at
    latest[k], its rightmost. Raises NotLinear (see segments())."""
    regexes, gaps = segments(pattern)
    pieces = [re.compile(r.encode("latin-1"), re.DOTALL | flags) for r in regexes]
    count, size = len(pieces), len(data)
    latest, ends = [0] * count, [0] * count
    end_by = size
    for k in range(count - 1, -1, -1):
        ends[k] = end_by
        start = _rightmost(pieces[k], data, end_by)
        if start is None:
            return []
        latest[k] = start
        if k:
            end_by = start - gaps[k - 1][1]
            if end_by < 0:
                return []
    found, pos = [], 0
    while pos <= size:
        m = pieces[0].search(data, pos, ends[0])
        if m is None:
            break
        first, end = m.start(), m.end()
        for k in range(1, count):
            greedy, least = gaps[k - 1]
            if greedy:
                m = pieces[k].match(data, latest[k], ends[k])
            else:
                m = pieces[k].search(data, end + least, ends[k])
            if m is None:   # ends[] promised a place for it: a bug here, never "not found"
                raise RuntimeError(f"piece {k} of {pattern!r} not found where it must be")
            end = m.end()
        found.append((first, end - first))
        pos = end if end > first else end + 1
    return found


def unbounded_repeat(regex: bytes, flags: int) -> bool:
    """Whether a regular expression (a PCRE part's) has a repeat of any
    length (*, +, {n,}): Python's re can take hours over a file built
    against one."""
    from re import _constants as c, _parser
    repeats = {c.MAX_REPEAT, c.MIN_REPEAT} | ({c.POSSESSIVE_REPEAT} if hasattr(c, "POSSESSIVE_REPEAT") else set())

    def walk(node) -> bool:
        if isinstance(node, (list, tuple, _parser.SubPattern)):
            items = node.data if isinstance(node, _parser.SubPattern) else node
            for item in items:
                if isinstance(item, tuple) and len(item) == 2 and item[0] in repeats:
                    lo, hi, sub = item[1]
                    if hi == c.MAXREPEAT or walk(sub):
                        return True
                elif walk(item):
                    return True
        return False

    return walk(_parser.parse(regex, flags))


# ----------------------------------------------------------------------
# Searching
# ----------------------------------------------------------------------

def _preview(data: bytes) -> str:
    head = data[:24]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in head)
    return f"{head.hex(' ')}  |{text}|"


def _yara_regex(regex: str) -> str:
    """The regex with its slashes escaped for YARA's /.../ syntax. A slash
    already escaped (as a PCRE part's must be) is left as it is."""
    return re.sub(r"(?<!\\)((?:\\\\)*)/", r"\1\\/", regex)


def _yara_usable() -> tuple[object | None, str | None]:
    """yara-x, if it's installed and can be run sandboxed here (sigsearch),
    and why not, if it's installed but can't: it never reads a flagged
    file in Ensign's own process."""
    engine = yaraengine.find()
    if engine is None:
        return None, None
    why = sigsearch.why_not_possible(sigsearch.MEMORY)
    return (None, why) if why else (engine, None)


def _window(part: Part) -> tuple[int, int] | None:
    """The offsets ClamAV requires a part's match in, when it's a fixed
    place in the file ("byte N", "bytes lo-hi"); None otherwise."""
    if part.position and part.position.startswith("byte "):
        want = int(part.position.split()[1])
        return want, want
    if part.position and part.position.startswith("bytes "):
        lo, hi = (int(x) for x in re.findall(r"\d+", part.position))
        return lo, hi
    return None


def _search_parts(sig: Signature, path: Path, data: bytes | None, memory: int | None,
                  fd: int | None = None) -> list[str]:
    """Search for every searchable part. Returns notes on what couldn't be.
    With yara-x, the search runs in a sandboxed child (sigsearch): `data`
    if it's held in memory, else the open file `fd` (at `path`)."""
    notes: list[str] = []
    engine, unsandboxed = _yara_usable()
    if unsandboxed:
        notes.append(f"yara-x wasn't used: {unsandboxed}.")
    rules, by_ident = [], {}
    for n, part in enumerate(sig.parts):
        ident = f"p{n}"
        try:
            if part.kind == "bytes":
                regex = to_regex(part.raw["pattern"])
                mods = part.modifiers or ""
                words = " ".join(w for w, m in (("nocase", "i"), ("wide", "w"), ("fullword", "f"))
                                 if m in mods)
                if "w" in mods and "a" in mods:
                    words += " ascii"
                rules.append((ident, f"/{_yara_regex(regex)}/s {words}".strip(), regex, mods))
            elif part.kind == "pcre":
                flags = part.raw["flags"]
                yflags = "".join(f for f in flags if f in "is")
                rules.append((ident, f"/{_yara_regex(part.raw['pcre'])}/{yflags}", part.raw["pcre"], flags))
            elif part.kind == "yara":
                rules.append((ident, None, part.raw["rule"], ""))
            else:
                continue
            by_ident[ident] = part
        except Untranslatable as why:
            part.note = f"Couldn't be searched for: {why}."

    if engine is not None:
        _search_sandboxed(sig, engine, rules, by_ident, path, data, fd, memory)
    else:
        if data is None:
            missing = "" if unsandboxed else f"{yaraengine.MISSING} "
            notes.append(f"{missing}Without it, only files up to {_RE_LIMIT // 2**20} MiB are searched.")
        for ident, string, raw, mods in rules:
            part = by_ident[ident]
            if string is None or data is None or ("w" in (mods or "")) or part.kind == "pcre" and \
                    any(f not in "is" for f in (mods or "")):
                part.note = part.note or "Not searched without yara-x."
                continue
            try:
                flags = re.DOTALL | (re.IGNORECASE if "i" in (mods or "") else 0)
                compiled = re.compile(raw.encode("latin-1"), flags)
            except re.error as exc:
                part.note = f"Couldn't be searched for ({exc})."
                continue
            if part.kind == "pcre" and unbounded_repeat(compiled.pattern, flags):
                part.note = ("Not searched without yara-x: its regular expression has a repeat of any "
                             "length, which Python's re can take hours over in a file built against it.")
                continue
            started = time.monotonic()
            if part.kind == "bytes":
                try:
                    found = find_all(part.raw["pattern"], data, flags & re.IGNORECASE)
                except NotLinear as why:
                    part.note = f"Not searched without yara-x: {why}, which Python's re can't search in linear time."
                    continue
            else:
                found = [(m.start(), m.end() - m.start()) for m in compiled.finditer(data)]
            _log_if_slow(sig, part, path, time.monotonic() - started)
            part.searched = True
            _keep(part, found, data, path)
    return notes


def _search_sandboxed(sig: Signature, engine, rules: list, by_ident: dict, path: Path,
                      data: bytes | None, fd: int | None, memory: int | None) -> None:
    """The yara-x search of every part, compiled here (the rules come from
    ClamAV's databases) and run in one sandboxed child (sigsearch). Every way
    the child fails is said on each part it was searching, never taken as
    "not found"."""
    route = sigsearch.MEMORY if data is not None else sigsearch.FILE
    why = sigsearch.why_not_possible(route)
    compiled, windows = {}, {}
    for ident, string, raw, _mods in rules:
        part = by_ident[ident]
        if why:
            part.note = f"Not searched: {why}."
            continue
        source = raw if string is None else f"rule {ident} {{ strings: $a = {string} condition: $a }}"
        try:
            compiled[ident] = engine.compile(source)
        except yaraengine.RuleError as exc:
            part.note = f"Couldn't be searched for: yara-x refused it ({str(exc).splitlines()[0]})."
            continue
        windows[ident] = _window(part)
    if not compiled:
        return
    size = len(data) if data is not None else os.fstat(fd).st_size
    try:
        answers = sigsearch.search(compiled, windows, keep=MAX_MATCHES, data=data, fd=fd, size=size,
                                   memory=memory, label=f"signature search of {sig.name}")
    except sigsearch.Failed as exc:
        for ident in compiled:
            by_ident[ident].note = f"The search didn't finish: {exc}."
        return
    for ident, got in answers.items():
        part = by_ident[ident]
        if isinstance(got, str):
            part.note = f"The search didn't finish: {got}."
            continue
        _log_if_slow(sig, part, path, got.took)
        part.searched = True
        _record(part, got.total, got.first, got.in_window, data, path)
        if got.total >= YARA_MATCH_CAP:
            _capped(part)


def _log_if_slow(sig: Signature, part: Part, path: Path, took: float) -> None:
    """Log a search that ran past SLOW_SEARCH, with how long it took. The
    log keeps errors only, so it's logged as one, to be seen."""
    if took > SLOW_SEARCH:
        log.error("slow signature search: part %s of %s took %.1fs in %s",
                  part.index if part.index is not None else 0, sig.name, took, path)


def _capped(part: Part) -> None:
    """Say that yara-x stopped recording this part's matches at the cap."""
    part.capped = True
    said = (f"Found at least {YARA_MATCH_CAP:,} times: yara-x stops recording matches there, so "
            f"the true count may be higher")
    if part.note and part.note.startswith("Found, but not"):
        # The match where ClamAV requires it may be one of those not recorded.
        part.note = f"{said}, and whether one is where ClamAV requires it couldn't be checked."
    else:
        part.note = f"{said}." + (f" {part.note}" if part.note else "")


def _keep(part: Part, found: list[tuple[int, int]], data: bytes | None, path: Path) -> None:
    """Record the matches the search without yara-x found (Python's re)."""
    found = sorted(set(found))
    window = _window(part)
    in_window = None if window is None else any(window[0] <= o <= window[1] for o, _ in found)
    _record(part, len(found), found[:MAX_MATCHES], in_window, data, path)


def _record(part: Part, total: int, first: list[tuple[int, int]], in_window: bool | None,
            data: bytes | None, path: Path) -> None:
    """A part's matches: `total` found, the `first` few shown (their bytes
    read here, never taken from the search), and whether one is inside the
    window ClamAV requires (_window), when it has one."""
    part.total = total
    for offset, length in first:
        chunk = data[offset:offset + length] if data is not None else _read(path, offset, length)
        part.matches.append(Match(offset, length, _preview(chunk)))
    if not total:
        part.note = part.note or NOT_IN_RAW
    elif in_window is False:
        where = "at" if part.position.startswith("byte ") else "within"
        part.note = f"Found, but not {where} {part.position}, where ClamAV requires it."
    elif in_window is None and part.position and part.position not in ("any", "whole file"):
        part.note = (f"ClamAV requires it at {part.position} (relative to the executable's entry "
                     f"point, a section, or the end); found at the offsets shown, not checked against "
                     f"that position.")


def _read(path: Path, offset: int, length: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            fh.seek(offset)
            return fh.read(min(length, 64))
    except OSError:
        return b""


# ----------------------------------------------------------------------
# Hashes and PE sections
# ----------------------------------------------------------------------

def _hash_parts(sig: Signature, path: Path, data: bytes | None, size: int) -> None:
    for part in sig.parts:
        if part.kind == "hash":
            want = part.raw["hash"]
            algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(want))
            if algo is None:
                part.note = "Not a hash Ensign can compute (a malformed line in the database)."
                continue
            try:
                got = _file_hash(path, data, algo)
            except OSError as exc:
                # Said on the part: never a part with nothing under it.
                part.searched = False
                part.note = f"The file couldn't be read to hash it ({exc.strerror or exc})."
                continue
            part.searched = True
            if got == want:
                part.matches, part.total = [Match(0, size, "the whole file")], 1
            else:
                part.note = "The file's hash doesn't match: it may have changed since the scan."
        elif part.kind == "section":
            _section_part(part, path, data)


def _file_hash(path: Path, data: bytes | None, algo: str) -> str:
    """The hash of `data`, or of the file at `path` read in pieces. A read
    error raises OSError: the callers say it, never take it as an answer."""
    h = hashlib.new(algo)
    if data is not None:
        h.update(data)
        return h.hexdigest()
    with open(path, "rb") as fh:
        while chunk := fh.read(8 * 2**20):
            h.update(chunk)
    return h.hexdigest()


def pe_sections(data: bytes) -> list[tuple[str, int, int]]:
    """(name, raw offset, raw size) of each section of a PE file, or []."""
    if len(data) < 64 or data[:2] != b"MZ":
        return []
    pe = int.from_bytes(data[60:64], "little")
    if data[pe:pe + 4] != b"PE\0\0":
        return []
    count = int.from_bytes(data[pe + 6:pe + 8], "little")
    optional = int.from_bytes(data[pe + 20:pe + 22], "little")
    table = pe + 24 + optional
    sections = []
    for k in range(min(count, 96)):
        at = table + 40 * k
        entry = data[at:at + 40]
        if len(entry) < 40:
            break
        name = entry[:8].rstrip(b"\0").decode("latin-1")
        raw_size = int.from_bytes(entry[16:20], "little")
        raw_ptr = int.from_bytes(entry[20:24], "little")
        sections.append((name, raw_ptr, raw_size))
    return sections


def _section_part(part: Part, path: Path, data: bytes | None) -> None:
    if data is None:
        part.note = "Too large to read here; PE sections weren't hashed."
        return
    want, size = part.raw["hash"], part.raw["size"]
    algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(want))
    if algo is None:
        part.note = "Not a hash Ensign can compute (a malformed line in the database)."
        return
    sections = pe_sections(data)
    part.searched = True
    if not sections:
        part.note = "The file isn't a Windows executable Ensign can read the sections of."
        return
    for name, offset, raw_size in sections:
        if size != "*" and str(raw_size) != size:
            continue
        if hashlib.new(algo, data[offset:offset + raw_size]).hexdigest() == want:
            part.matches.append(Match(offset, raw_size, f"section {name or '(unnamed)'}"))
    part.total = len(part.matches)
    if not part.matches:
        part.note = ("No section matches in the raw file. ClamAV also hashes the sections of a "
                     "packed program after unpacking it, which is the likely reason.")


# ----------------------------------------------------------------------
# Logical expressions
# ----------------------------------------------------------------------

def evaluate(expression: str, counts: dict[int, int]) -> bool | None:
    """A logical signature's expression, on how many times each subsignature
    matched. None if it can't be read."""
    tokens = re.findall(r"\d+|[()&|=<>,]", expression)
    if "".join(tokens) != expression.replace(" ", ""):
        return None
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def atom() -> tuple[int, int]:
        """(matches, distinct subsignatures matched) for one operand."""
        tok = take()
        if tok == "(":
            value = expr()
            if take() != ")":
                raise ValueError
        elif tok.isdigit():
            n = counts.get(int(tok), 0)
            value = (n, 1 if n else 0)
        else:
            raise ValueError
        if peek() in ("=", "<", ">"):
            op = take()
            x = int(take())
            y = None
            if peek() == ",":
                take()
                y = int(take())
            total, distinct = value
            ok = {"=": total == x, "<": total < x, ">": total > x}[op]
            if y is not None:
                ok = ok and (distinct >= y if op != "<" else distinct < y)
            return (1, 1) if ok else (0, 0)
        return value

    def expr() -> tuple[int, int]:
        left = atom()
        while peek() in ("&", "|"):
            op = take()
            right = atom()
            if op == "&":
                left = (left[0] + right[0], left[1] + right[1]) if left[0] and right[0] else (0, 0)
            else:
                left = (left[0] + right[0], left[1] + right[1])
        return left

    try:
        result = expr()
        if pos != len(tokens):
            return None
    except (ValueError, IndexError, TypeError):
        return None
    return result[0] > 0


# ----------------------------------------------------------------------
# All together
# ----------------------------------------------------------------------

# Shown in the text beside a signature's bytes, inside each of its own
# parts: see _defang.
BREAK = "·"


def _needles(sig: Signature) -> list[str]:
    """The signature's own text: every run of two or more printable bytes in
    its byte patterns, lowercased (ClamAV can match without case)."""
    found = set()
    for part in sig.parts:
        pattern = part.raw.get("pattern")
        if not pattern:
            continue
        for run in re.findall(r"(?:[0-9a-fA-F]{2}){2,}", pattern):
            data = bytes.fromhex(run)
            if all(32 <= b < 127 for b in data):
                found.add(data.decode("ascii").lower())
    return sorted(found, key=len, reverse=True)


def _break(text: str, needles: list[str]) -> str:
    """text with a BREAK in the middle of every place it holds one of the
    signature's own parts. Each pass breaks every copy it finds; passes go
    on until none is left (overlapping parts can need more than one). It
    ends: each pass adds a BREAK inside a match, and no part holds one."""
    pattern = re.compile("|".join(re.escape(n) for n in needles), re.IGNORECASE)

    def cut(m: re.Match) -> str:
        half = len(m.group(0)) // 2
        return m.group(0)[:half] + BREAK + m.group(0)[half:]
    while True:
        broken = pattern.sub(cut, text)
        if broken == text:
            return text
        text = broken


def _defang(sig: Signature) -> Signature:
    """Put a BREAK inside every copy of the signature's own text in what's
    shown (the "text:" beside a part, the text column beside a match).

    Shown whole, a signature's parts are exactly what it looks for: copy
    triage's output into a note, a chat or a bug report, and that copy is
    flagged too (a clipboard manager's history was). The hex beside them
    is left exact; only the readable text gets the dot."""
    needles = _needles(sig)
    if not needles:
        return sig
    for part in sig.parts:
        head, sep, text = part.shown.partition("  (text: ")
        if sep:
            part.shown = head + sep + _break(text, needles)
        for m in part.matches:
            hexes, sep, text = m.preview.partition("  |")
            if sep:
                m.preview = hexes + sep + _break(text, needles)
    return sig


CHANGED = "The file changed since it was hashed, so where its parts match isn't shown."


def locate(db_dir: Path, reported: str, path: Path, size: int, data: bytes | None = None,
           sha256: str | None = None, memory_percent: int = yarachild.DEFAULT_MEMORY_PERCENT) -> Signature:
    """The signature ClamAV reported, decoded, with where it matches in the
    file at `path` (`size` bytes), or in `data` when given (a sample cut
    from a larger file, held in memory). With `sha256`, a file read whole
    must have that content, or nothing is shown as its matches (CHANGED).
    Its own text is shown broken (_defang), so what's printed can't be
    flagged for holding it. yara-x's search runs within `memory_percent`
    of RAM (the config's yara_memory_percent)."""
    memory = yarachild.allowance(memory_percent)
    return _defang(_locate(db_dir, reported, path, size, data, sha256, memory))


def unshown(sig: Signature, why: str) -> Signature:
    """`sig` with nothing shown as a match or a result, and why."""
    for part in sig.parts:
        part.searched, part.matches, part.total, part.capped = False, [], 0, False
    sig.holds, sig.note = None, why
    return sig


def read_whole(size: int) -> bool:
    """Whether a file of `size` bytes is read into memory to be searched
    (and its hash checked), rather than searched where it is."""
    return size <= (_RE_LIMIT if _yara_usable()[0] is None else 256 * 2**20)


def _locate(db_dir: Path, reported: str, path: Path, size: int, data: bytes | None,
            sha256: str | None, memory: int | None) -> Signature:
    sig = find(db_dir, reported)
    if not sig.parts:
        return sig
    # Opened the way the scanner opens files: a FIFO put in the file's place
    # is refused rather than waited on, and everything below reads this one
    # open file (/proc/self/fd), never the path again.
    if data is None:
        try:
            fd, before = open_for_scan(path)
        except (OSError, NotScannable) as exc:
            sig.note = f"The file couldn't be read ({exc.strerror or 'not a regular file'})."
            return sig
        try:
            return _locate_open(sig, fd, before, size, sha256, memory)
        finally:
            os.close(fd)
    return _searched(sig, path, data, size, memory)


def _locate_open(sig: Signature, fd: int, before: os.stat_result, size: int,
                 sha256: str | None, memory: int | None) -> Signature:
    here = Path(f"/proc/self/fd/{fd}")
    if read_whole(size):
        try:
            with os.fdopen(fd, "rb", closefd=False) as fh:
                data = fh.read()
        except OSError as exc:
            sig.note = f"The file couldn't be read ({exc.strerror or exc})."
            return sig
        if sha256 is not None and hashlib.sha256(data).hexdigest() != sha256:
            return unshown(sig, CHANGED)
        return _searched(sig, here, data, size, memory)
    # Too large to hold: searched where it is, then checked to be the
    # content `sha256` names: unchanged meanwhile (only the kernel sets
    # ctime), and hashed again. Slow for a huge file, never skipped.
    sig = _searched(sig, here, None, size, memory, fd)
    if sha256 is None:
        return sig
    try:
        same = not changed_since_open(fd, before) and _file_hash(here, None, "sha256") == sha256
    except OSError as exc:
        # Not known to be the content scanned, but not known to have changed either: said as it is.
        return unshown(sig, f"The file couldn't be read again to check it's the content scanned "
                            f"({exc.strerror or exc}), so where its parts match isn't shown.")
    return sig if same else unshown(sig, CHANGED)


def _searched(sig: Signature, path: Path, data: bytes | None, size: int, memory: int | None,
              fd: int | None = None) -> Signature:
    _hash_parts(sig, path, data, size)
    notes = _search_parts(sig, path, data, memory, fd)
    if notes:
        sig.note = " ".join(filter(None, [sig.note, *notes]))
    if sig.expression is not None:
        counts = {p.index: p.total for p in sig.parts if p.index is not None and p.searched}
        unsearched = [p.index for p in sig.parts if p.index is not None and not p.searched]
        capped = [p.index for p in sig.parts if p.index is not None and p.capped]
        if capped and re.search(r"[=<>]", sig.expression):
            # The expression compares how many times parts appear, and a
            # count stopped at the cap: whether it holds isn't known.
            sig.note = " ".join(filter(None, [sig.note, (
                f"Its logic counts how often parts appear, and part{'s' if len(capped) > 1 else ''} "
                f"{', '.join(map(str, capped))} appeared more often than yara-x records "
                f"({YARA_MATCH_CAP:,}), so whether it holds wasn't decided.")]))
        elif not unsearched:
            sig.holds = evaluate(sig.expression, counts)
    return sig

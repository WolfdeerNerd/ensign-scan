"""YARA rules for files too large for ClamAV, made from ClamAV's own signatures.

The sweep (scanner.sweep_huge) reads a file over ~2 GiB in overlapping
slices and hands each one to clamscan. That finds most signatures, but by
design it misses two kinds:

  * signatures tied to a position: an offset from the start ("at byte
    3,000,000,000"), from the end ("100 bytes before the end"), or from an
    executable's entry point or sections. A slice has its own start and
    end, so the positions are wrong in every slice but the first or last.
  * patterns that can stretch further than the slices overlap (1 MiB),
    such as "these bytes, then anything, then those bytes".

This module turns exactly those signatures, from ClamAV's body-signature
databases (.ndb), into YARA rules, which scan the whole file in one pass.
Everything else stays with the sweep. A rule that can't be translated
faithfully is skipped and counted, never guessed at. An experiment
(docs/Large_Files_Research.md) checked the translation against clamscan:
2,000 of 2,000 test files agreed.

The rules are rebuilt whenever freshclam has changed the databases. Before
a run that sweeps, ensure() compares the databases with the ones the
rules were built from, rebuilds if they differ, and says so if a rebuild
fails. `ensign-scan --update-rules` does the same on its own.

The rules are stored as YARA source text, never compiled: a file of
compiled rules holds every signature's raw bytes, and ClamAV flags it
as infected.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import yaraengine
from .fsutil import is_file_or_raise

# Bump when the translation changes, so existing rules are rebuilt.
CONVERTER_VERSION = 3   # 2: companion rules for the match cap; each rule's `place`. 3: the weak sets

# The sweep's slice overlap (scanner._SWEEP_OVERLAP_MAX). A floating
# pattern that can't be longer than this is found whole in some slice.
SWEEP_OVERLAP = 2**20

# A pattern with fewer than this many fully known bytes in a row is "weak":
# its short anchors make the matcher stop constantly on false candidates, so
# it can be far slower, and on some files (mostly zeros, against patterns of
# zeros) keep far more matches. Weak signatures go into rule sets of their
# own (the *_weak buckets), which the sweep runs as a second YARA pass in a
# child of its own (scanner._yara_one): that pass failing never takes away
# what the main one found.
MIN_FIXED_RUN = 4
# ClamAV refuses a body signature with no two known bytes in a row ("41??42",
# "Malformed database", checked with clamscan 1.5.4), so none is in a
# database it loads, and no rule is made for one.
CLAMAV_MIN_FIXED_RUN = 2
WEAK = "_weak"

# ClamAV skips a signature whose functionality-level range excludes its
# engine. Current engines are far above the old values seen as a maximum
# ("retired"), and a signature asking for a minimum above this is left
# out rather than assumed to apply.
ASSUMED_ENGINE_FLEVEL = 200

# ClamAV target type -> bucket. Missing types are skipped: 3 (HTML),
# 4 (mail) and 7 (text) are matched by ClamAV against a normalised copy
# of the file, so the same bytes aren't in the raw file.
BUCKETS = {"0": "any", "1": "pe", "6": "elf"}
MODULE_FOR_BUCKET = {"any": None, "pe": "pe", "elf": "elf",
                     "any" + WEAK: None, "pe" + WEAK: "pe", "elf" + WEAK: "elf"}

# Ensign's own rule, compiled in with the others: after every build and
# every load it must match SELFTEST_DATA, or the rules aren't trusted.
# It uses both things the converted rules rely on: an end-of-file offset
# and an unbounded gap.
SELFTEST_RULE = """rule ensign_selftest {
  meta:
    clamav_name = "Ensign.SelfTest"
  strings:
    $a = { 45 4E 53 49 47 4E [-] 53 45 4C 46 54 45 53 54 }
  condition:
    $a and uint32(filesize - 4) == 0x4E474953
}
"""
SELFTEST_DATA = b"ENSIGN" + b"\0" * 4096 + b"SELFTEST" + b"SIGN"
SELFTEST_NAME = "Ensign.SelfTest"

RULES_DIRNAME = "yara"
# Where freshclam keeps the databases when clamd.conf doesn't say.
DEFAULT_DATABASE_DIR = "/var/lib/clamav"
STATE_NAME = "clamav-gaps.json"


class Skip(Exception):
    """This signature can't be translated faithfully; the message says why."""


class Unneeded(Exception):
    """The sweep already finds this signature; no rule needed."""


# ----------------------------------------------------------------------
# Reading ClamAV's databases
# ----------------------------------------------------------------------

# What freshclam and the user put in ClamAV's database folder that Ensign
# reads: the signed databases, loose .ndb signatures, the ignore lists, and
# the whole-file hash signatures and allowlists (hashsigs.py).
_DB_SUFFIXES = (".cvd", ".cld", ".ndb", ".ign", ".ign2", ".hdb", ".hsb", ".fp", ".sfp")



def _hint() -> str:
    from .commands import prefix
    return prefix()

def database_files(db_dir: Path, suffixes: tuple[str, ...] = _DB_SUFFIXES) -> list[Path]:
    """The database files in db_dir. One that can't be checked raises
    OSError (callers say so) instead of being left out: from Python 3.14,
    is_file() is False for every error."""
    return sorted(p for p in db_dir.iterdir() if p.suffix.lower() in suffixes and is_file_or_raise(p))


def fingerprint(db_dir: Path) -> str:
    """Which databases the rules are made from: name, size and time of
    each file freshclam writes. Any update changes it."""
    h = hashlib.sha256()
    for path in database_files(db_dir):
        st = path.stat()
        h.update(f"{path.name}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return h.hexdigest()


def each_database(db_dir: Path, suffixes: tuple[str, ...], take) -> dict[str, int]:
    """Call take(name, data, container) for every database file ending in
    one of `suffixes`: loose ones in db_dir, and the members of each
    .cvd/.cld (container: that file's name; None for a loose file).
    Returns {database: version} for the signed ones.

    A .cvd/.cld file is a 512-byte text header ("ClamAV-VDB:date:version:
    ...") followed by a tar archive, gzip-compressed in a .cvd. Members are
    read into memory; nothing is extracted to disk.
    """
    versions: dict[str, int] = {}
    for path in database_files(db_dir):
        if path.suffix.lower() in (".cvd", ".cld"):
            with open(path, "rb") as fh:
                header = fh.read(512).decode("latin-1").split(":")
                if len(header) > 2 and header[2].isdigit():
                    versions[path.stem] = int(header[2])
                with tarfile.open(fileobj=fh, mode="r|*") as tar:
                    for member in tar:
                        if member.isfile() and member.name.endswith(suffixes):
                            take(os.path.basename(member.name), tar.extractfile(member).read(), path.name)
        elif path.name.endswith(suffixes):
            take(path.name, path.read_bytes(), None)
    return versions


def ignore_list(name: str, text: str) -> set[str]:
    """Signature names on one of ClamAV's ignore lists."""
    if name.endswith(".ign2"):       # "SigName" or "SigName:md5"
        return {ln.split(":")[0].strip() for ln in text.splitlines()}
    return {ln.split(":")[-1].strip() for ln in text.splitlines()}   # .ign: "dbfile:line:SigName"


def read_databases(db_dir: Path) -> tuple[list[tuple[str, str]], set[str], dict[str, int]]:
    """(ndb lines as (source, line), names on ClamAV's ignore lists,
    {database: version})."""
    ndb: list[tuple[str, str]] = []
    ignored: set[str] = set()

    def take(name: str, data: bytes, container: str | None) -> None:
        text = data.decode("latin-1")
        if name.endswith(".ndb"):
            # A signature from a signed database (main.cvd, daily.cld) keeps
            # its name; ClamAV names every other one NAME.UNOFFICIAL, so the
            # rules do too. "daily.cvd/daily.ndb" marks the signed kind.
            source = f"{container}/{name}" if container else name
            ndb.extend((source, ln) for ln in text.splitlines() if ln.strip())
        else:
            ignored.update(ignore_list(name, text))

    versions = each_database(db_dir, (".ndb", ".ign", ".ign2"), take)
    return ndb, ignored, versions


# ----------------------------------------------------------------------
# Translating one signature
# ----------------------------------------------------------------------
#
# ClamAV .ndb line:   Name:TargetType:Offset:HexSignature[:MinFL[:MaxFL]]
#
#   41          byte                     41
#   ??  4?  ?1  any byte / half a byte   ??  4?  ?1
#   *           any number of bytes      [-]
#   {n}         exactly n bytes          [n]
#   {-n}        n bytes or fewer         [0-n]
#   {n-}        n bytes or more          [n-]
#   {n-m}       n to m bytes             [n-m]
#   [n-m]       same idea, older form    [n-m]
#   (aa|bbcc)   one of these             ( AA | BB CC )
#   !(aa|bb)    none of these            -- skipped
#   (B) (L) (W) word/line boundaries     -- skipped

_BYTE = re.compile(r"[0-9a-fA-F?]{2}")


def parse_hex(sig: str, inside_alt: bool = False) -> list:
    """A ClamAV hex signature as tokens: ("b", "4A") a byte, ("j", lo, hi
    or None) a gap, ("alt", [tokens, ...]) alternatives."""
    out: list = []
    i, n = 0, len(sig)
    while i < n:
        ch = sig[i]
        if ch == "*":
            out.append(("j", 0, None))
            i += 1
        elif ch in "{[":
            close = "}" if ch == "{" else "]"
            end = sig.find(close, i)
            if end < 0:
                raise Skip("malformed gap")
            out.append(("j", *_parse_range(sig[i + 1:end])))
            i = end + 1
        elif ch == "!":
            raise Skip("negated alternative")
        elif ch == "(":
            end = _matching_paren(sig, i)
            inner = sig[i + 1:end]
            if inner in ("B", "L", "W"):
                raise Skip("boundary marker")
            alts = [parse_hex(part, inside_alt=True) for part in _split_alts(inner)]
            if any(not a for a in alts):
                raise Skip("empty alternative")
            out.append(("alt", alts))
            i = end + 1
        elif _BYTE.match(sig, i):
            out.append(("b", sig[i:i + 2].upper()))
            i += 2
        else:
            raise Skip("malformed hex")

    merged: list = []   # neighbouring gaps add up: {2}{3} is {5}
    for tok in out:
        if tok[0] == "j" and merged and merged[-1][0] == "j":
            _, lo, hi = merged[-1]
            hi = None if hi is None or tok[2] is None else hi + tok[2]
            merged[-1] = ("j", lo + tok[1], hi)
        else:
            merged.append(tok)
    if not merged:
        raise Skip("empty signature")
    if merged[0][0] == "j" or merged[-1][0] == "j":
        raise Skip("gap at start or end")
    if inside_alt and any(t[0] == "j" and t[2] is None for t in merged):
        raise Skip("unbounded gap inside alternative")
    return merged


def _parse_range(text: str) -> tuple[int, int | None]:
    try:
        if "-" not in text:
            return int(text), int(text)
        lo, hi = text.split("-", 1)
        return (int(lo) if lo else 0), (int(hi) if hi else None)
    except ValueError:
        raise Skip("malformed gap") from None


def _matching_paren(sig: str, start: int) -> int:
    depth = 0
    for i in range(start, len(sig)):
        if sig[i] == "(":
            depth += 1
        elif sig[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    raise Skip("unbalanced parentheses")


def _split_alts(inner: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "|" and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def render_hex(tokens: list) -> str:
    parts = []
    for tok in tokens:
        if tok[0] == "b":
            parts.append(tok[1])
        elif tok[0] == "j":
            _, lo, hi = tok
            parts.append(f"[{lo}]" if lo == hi else f"[{lo}-{'' if hi is None else hi}]")
        else:
            parts.append("( " + " | ".join(render_hex(a) for a in tok[1]) + " )")
    return " ".join(parts)


def longest_fixed_run(tokens: list) -> int:
    best = run = 0
    for tok in tokens:
        run = run + 1 if tok[0] == "b" and "?" not in tok[1] else 0
        best = max(best, run)
    return best


def max_span(tokens: list) -> float:
    """The most bytes a match can cover (inf for an unbounded gap)."""
    total = 0.0
    for tok in tokens:
        if tok[0] == "b":
            total += 1
        elif tok[0] == "j":
            total += float("inf") if tok[2] is None else tok[2]
        else:
            total += max(max_span(a) for a in tok[1])
    return total


_OFFSET = re.compile(
    r"^(?:(?P<abs>\d+)"
    r"|EOF-(?P<eof>\d+)"
    r"|EP(?P<ep>[+-]\d+)"
    r"|S(?P<sec>\d+)\+(?P<secoff>\d+)"
    r"|SL\+(?P<last>\d+)"
    r"|SE(?P<whole>\d+))"
    r"(?:,(?P<shift>\d+))?$"
)


def place(offset: str) -> str | None:
    """Where a match of this signature may start, as the YARA child reads
    it back to report which match counts (yarachild.first_in_place):
    "anywhere", "start:N:S" (from byte N up to S bytes after), or
    "end:N:S" (N bytes before the end, up to S after). None for a place
    tied to the executable's layout (entry point, sections), which only
    yara-x works out: no offset is given for those, never a wrong one."""
    if offset == "*":
        return "anywhere"
    m = _OFFSET.match(offset)
    if not m:
        return None
    span = int(m["shift"] or 0)
    if m["abs"] is not None:
        return f"start:{int(m['abs'])}:{span}"
    if m["eof"] is not None:
        return f"end:{int(m['eof'])}:{span}"
    return None


def render_condition(offset: str, bucket: str) -> str:
    """ClamAV's Offset field -> a YARA condition on where $a may start."""
    if offset == "*":
        return "$a"
    m = _OFFSET.match(offset)
    if not m:
        raise Skip("unknown offset form")
    shift = m["shift"]
    if m["abs"] is not None:
        base = m["abs"]
    elif m["eof"] is not None:
        base = f"filesize - {m['eof']}"
    else:
        # The rest depend on the executable's layout, which the pe and elf
        # modules read.
        if bucket == "any":
            raise Skip("executable-relative offset on a non-executable target")
        if m["ep"] is not None:
            base = f"{bucket}.entry_point {m['ep'][0]} {m['ep'][1:]}"
        else:
            start, size = ("raw_data_offset", "raw_data_size") if bucket == "pe" else ("offset", "size")
            if m["sec"] is not None:
                base = f"{bucket}.sections[{m['sec']}].{start} + {m['secoff']}"
            elif m["last"] is not None:
                base = f"{bucket}.sections[{bucket}.number_of_sections - 1].{start} + {m['last']}"
            else:   # SEx: anywhere inside section x
                sec = f"{bucket}.sections[{m['whole']}]"
                return f"$a in ({sec}.{start}..{sec}.{start} + {sec}.{size})"
    if shift is None:
        return f"$a at {base}"
    return f"$a in ({base}..{base} + {shift})"


@dataclass
class Converted:
    bucket: str
    name: str
    source: str
    hex: str
    condition: str
    place: str | None = None   # see place()

    def rule(self, ident: str) -> str:
        """The rule, and for a condition on a range of offsets ("$a in
        (x..y)") its companion: the same pattern, true when yara-x recorded
        as many matches of it as it keeps (yaraengine.MATCH_CAP). Past that
        no further match is recorded, so the range can't be seen into: the
        companion, marked `undecided = true`, says so instead of the rule
        quietly not matching. A single offset ("$a at x") is checked
        directly, whatever the count, and a plain "$a" is true once any
        match is recorded: neither needs one. Returned as one text, so the
        build never keeps one without the other."""
        name = self.name.replace("\\", "\\\\").replace('"', '\\"')
        source = self.source.replace("\\", "\\\\").replace('"', '\\"')
        meta = f'  meta:\n    clamav_name = "{name}"\n    source = "{source}"\n'
        if self.place is not None:
            meta += f'    place = "{self.place}"\n'
        strings = f"  strings:\n    $a = {{ {self.hex} }}\n"
        text = f"rule {ident} {{\n{meta}{strings}  condition:\n    {self.condition}\n}}\n"
        if self.condition.startswith("$a in ("):
            text += (f"rule {ident}_cap {{\n{meta}    undecided = true\n{strings}"
                     f"  condition:\n    #a >= {yaraengine.MATCH_CAP}\n}}\n")
        return text


def convert_line(source: str, line: str, ignored: set[str]) -> Converted:
    """One .ndb line as a rule, if the sweep can miss it. Raises Unneeded
    for a signature the sweep finds anyway, Skip for one that can't be
    translated."""
    fields = line.strip().split(":")
    if len(fields) < 4:
        raise Skip("malformed line")
    name, target, offset, hexsig = fields[:4]
    if name in ignored:
        raise Skip("disabled by ClamAV's ignore list")
    if len(fields) > 4 and fields[4].isdigit() and int(fields[4]) > ASSUMED_ENGINE_FLEVEL:
        raise Skip("needs a newer engine (min functionality level)")
    if len(fields) > 5 and fields[5].isdigit() and int(fields[5]) < ASSUMED_ENGINE_FLEVEL:
        raise Skip("retired (max functionality level)")
    bucket = BUCKETS.get(target)
    if bucket is None:
        raise Skip(f"target type {target} not handled")
    tokens = parse_hex(hexsig)
    if offset == "*" and max_span(tokens) <= SWEEP_OVERLAP:
        raise Unneeded()
    run = longest_fixed_run(tokens)
    if run < CLAMAV_MIN_FIXED_RUN:
        raise Skip(f"ClamAV refuses it too (no {CLAMAV_MIN_FIXED_RUN} known bytes in a row)")
    shown_name = name if "/" in source else f"{name}.UNOFFICIAL"
    # The condition names the module (pe, elf) by the bucket's base name.
    return Converted(bucket + (WEAK if run < MIN_FIXED_RUN else ""), shown_name, source, render_hex(tokens),
                     render_condition(offset, bucket), place(offset))


# ----------------------------------------------------------------------
# Building, storing and loading
# ----------------------------------------------------------------------

def _header(bucket: str) -> str:
    module = MODULE_FOR_BUCKET[bucket]
    return f'import "{module}"\n' if module else ""


def _compiles(engine: yaraengine.Engine, header: str, texts: list[str]) -> bool:
    try:
        engine.compile(header + "".join(texts))
        return True
    except yaraengine.RuleError:
        return False


def _keep_compiling(engine: yaraengine.Engine, header: str, texts: list[str]) -> list[str]:
    """The rules the engine accepts. One compile for the whole set when all
    is well; otherwise halve and retry, so a few refused rules cost a few
    dozen compiles instead of one per rule."""
    if not texts or _compiles(engine, header, texts):
        return texts
    if len(texts) == 1:
        return []
    mid = len(texts) // 2
    return _keep_compiling(engine, header, texts[:mid]) + _keep_compiling(engine, header, texts[mid:])


@dataclass
class Build:
    sources: dict[str, str]            # bucket -> YARA source text
    counts: dict[str, int]             # bucket -> rules
    signatures_read: int
    covered_by_sweep: int
    skipped: dict[str, int]
    versions: dict[str, int]


def build(db_dir: Path, engine: yaraengine.Engine) -> Build:
    ndb, ignored, versions = read_databases(db_dir)
    if not ndb:
        raise RuntimeError(f"no .ndb signatures found in {db_dir}")
    skipped: Counter = Counter()
    unneeded = 0
    per_bucket: dict[str, list[Converted]] = {b: [] for b in MODULE_FOR_BUCKET}
    for source, line in ndb:
        try:
            conv = convert_line(source, line, ignored)
        except Unneeded:
            unneeded += 1
            continue
        except Skip as why:
            skipped[str(why)] += 1
            continue
        per_bucket[conv.bucket].append(conv)
    sources, counts = {}, {}
    for bucket, items in per_bucket.items():
        header = _header(bucket)
        texts = [conv.rule(f"clam_{bucket}_{idx}") for idx, conv in enumerate(items)]
        if bucket == "any":
            texts.append(SELFTEST_RULE)
        kept = _keep_compiling(engine, header, texts)
        refused = len(texts) - len(kept)
        if refused:
            skipped[f"refused by {engine.name}"] += refused
        sources[bucket] = header + "".join(kept)
        counts[bucket] = len(kept) - (1 if bucket == "any" and SELFTEST_RULE in kept else 0)
    return Build(sources, counts, len(ndb), unneeded, dict(skipped.most_common()), versions)


def rules_dir(data_dir: Path) -> Path:
    return data_dir / RULES_DIRNAME


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def read_state(data_dir: Path) -> dict:
    try:
        return json.loads((rules_dir(data_dir) / STATE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write_state(data_dir: Path, state: dict) -> None:
    folder = rules_dir(data_dir)
    folder.mkdir(parents=True, exist_ok=True)
    _write_atomic(folder / STATE_NAME, json.dumps(state, indent=2, sort_keys=True) + "\n")


def _stamp(db_dir: Path, engine: yaraengine.Engine) -> dict:
    # The engine's version too: a newer yara-x may refuse a rule the old
    # one took, and rebuilding is what finds and drops it.
    return {"fingerprint": fingerprint(db_dir), "engine": engine.name,
            "engine_version": engine.version, "converter": CONVERTER_VERSION,
            "overlap": SWEEP_OVERLAP}


@dataclass
class Loaded:
    """Compiled rules ready to scan with, and what they were built from."""
    engine: yaraengine.Engine
    compiled: dict                      # bucket -> engine's compiled rules
    count: int
    built_at: str
    versions: dict[str, int] = field(default_factory=dict)
    # bucket -> the signature names its rules report (their clamav_name):
    # a YARA child's hit is taken only if it names one of these.
    names: dict[str, frozenset[str]] = field(default_factory=dict)
    # bucket -> how many rules it has (the weak ones are a second YARA pass).
    counts: dict[str, int] = field(default_factory=dict)


def _ready(engine: yaraengine.Engine, result: Build) -> Loaded:
    """Compile a build's rules and run the self-test. Raises on any doubt."""
    if not sum(result.counts.values()):
        raise RuntimeError("the conversion produced no rules")
    compiled = {bucket: engine.compile(result.sources[bucket]) for bucket in MODULE_FOR_BUCKET}
    hits = engine.scan_bytes(compiled["any"], SELFTEST_DATA)
    if not any(h.meta.get("clamav_name") == SELFTEST_NAME for h in hits):
        raise RuntimeError(f"self-test failed: {engine.label} didn't match Ensign's test rule")
    if engine.scan_bytes(compiled["any"], b"ENSIGN" + b"\0" * 64 + b"SELFTEST"):
        raise RuntimeError(f"self-test failed: {engine.label} matched data it shouldn't")
    return Loaded(engine, compiled, sum(result.counts.values()),
                  time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), result.versions,
                  {bucket: rule_names(result.sources[bucket]) for bucket in MODULE_FOR_BUCKET},
                  dict(result.counts))


_NAME_META = re.compile(r'clamav_name = "((?:[^"\\]|\\.)*)"')


def rule_names(source: str) -> frozenset[str]:
    """The clamav_name of every rule in YARA source Ensign built
    (Converted.rule and SELFTEST_RULE), unescaped."""
    return frozenset(re.sub(r"\\(.)", r"\1", m) for m in _NAME_META.findall(source))


def fresh(db_dir: Path, engine: yaraengine.Engine) -> Loaded:
    """The rules the sweep scans with: built from ClamAV's databases right
    now, in memory, and self-tested. Never read back from the copy in
    Ensign's data folder (update() writes it, to read): that folder is
    yours to write, and so is anything running as you, which could remove
    the one rule that matches it. ClamAV's databases are root's. Raises on
    any failure."""
    return _ready(engine, build(db_dir, engine))


@dataclass
class Status:
    loaded: Loaded | None      # None: the YARA pass can't run this time
    ok: bool                   # False: the user must hear about it
    message: str               # one or two plain sentences for the top of the run
    rebuilt: bool = False
    # Something went wrong (shown in red), as opposed to "not installed",
    # which is a choice (shown in yellow).
    failed: bool = True
    # Rules are stored and can be loaded (update(..., load=False) leaves
    # `loaded` empty on purpose, to compile them only when needed).
    available: bool = False


def update(data_dir: Path, db_dir: Path, engine: yaraengine.Engine | None, by_hand: bool = False,
           force: bool = False, load: bool = True) -> Status:
    """Rebuild the rules if the databases changed since the last build, or
    the last try failed, then load them. `by_hand` (--update-rules):
    rebuild in any case, and accept a big drop in the rule count, with a
    warning, instead of refusing it.

    A failed rebuild keeps the previous rules, which are still used, and
    says so. The failure is also recorded, so every run reports it, and
    tries again, until a rebuild succeeds.
    """
    if engine is None:
        return Status(None, False, f"YARA check of files too large for ClamAV is off: "
                                   f"{yaraengine.MISSING}.", failed=False)
    state = read_state(data_dir)
    error = warning = None
    try:
        stamp = _stamp(db_dir, engine)
    except OSError as exc:
        stamp = None
        error = f"couldn't read ClamAV's databases in {db_dir} ({exc.strerror or exc})"
    present = all((rules_dir(data_dir) / f"clamav-gaps-{b}.yar").is_file() for b in MODULE_FOR_BUCKET)
    current = stamp is not None and present and not state.get("last_error") \
        and all(state.get(k) == v for k, v in stamp.items())
    result = None
    rebuilt = False
    if stamp is not None and (by_hand or force or not current):
        started = time.monotonic()
        try:
            result = build(db_dir, engine)
            total = sum(result.counts.values())
            previous = sum(state.get("counts", {}).values())
            if total == 0:
                raise RuntimeError("the conversion produced no rules")
            if previous and total < previous // 2:
                drop = (f"the conversion produced {total} rules, less than half the {previous} "
                        f"from the last build")
                if not by_hand:
                    raise RuntimeError(drop + ", so ClamAV's databases may be damaged (the sweep "
                                       "builds its rules from them as they are, and says so). If "
                                       "ClamAV really dropped them, accept the new count with "
                                       f"{_hint()} update-rules")
                warning = drop
            folder = rules_dir(data_dir)
            folder.mkdir(parents=True, exist_ok=True)
            for bucket, text in result.sources.items():
                _write_atomic(folder / f"clamav-gaps-{bucket}.yar", text)
            state = {**stamp, "built_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                     "counts": result.counts,
                     "signatures_read": result.signatures_read,
                     "covered_by_sweep": result.covered_by_sweep, "skipped": result.skipped,
                     "versions": result.versions, "build_seconds": round(time.monotonic() - started, 1)}
            _write_state(data_dir, state)
            rebuilt = True
        except Exception as exc:   # any failure: keep the old rules, and say so
            error = str(exc) or type(exc).__name__
    if error:
        state["last_error"] = error
        state["last_error_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
        try:
            _write_state(data_dir, state)
        except OSError:
            pass
    if not load and state.get("counts"):
        # Up to date (or rebuilt, which compiled them already): report from
        # the stored state. Compiling 50,000 rules takes seconds and
        # hundreds of MB, so it waits until a file actually needs them.
        return _unloaded_status(data_dir, engine, state, error, warning, rebuilt)
    loaded = None
    if not error and stamp is not None:
        try:
            # What was just built, or a fresh build: never the copy on disk.
            loaded = _ready(engine, result) if result is not None else fresh(db_dir, engine)
        except Exception as exc:
            return Status(None, False, f"YARA rules for files too large for ClamAV couldn't be "
                                       f"loaded ({exc}). Those files get the sweep only. Retry: "
                                       f"{_hint()} update-rules")
    if error:
        return Status(None, False, f"YARA rules for files too large for ClamAV couldn't be built "
                                   f"({error}). Those files get the sweep only. Retry: "
                                   f"{_hint()} update-rules")
    if loaded is None:
        return Status(None, False, "YARA rules for files too large for ClamAV are missing. "
                                   f"Build them: {_hint()} update-rules")
    word = "rebuilt just now" if rebuilt else "up to date"
    message = (f"YARA rules for files too large for ClamAV: {loaded.count} "
               f"signature{'' if loaded.count == 1 else 's'}, {word} "
               f"({engine.label}).")
    if warning:
        return Status(loaded, False, message + f" Note: {warning}.", rebuilt, available=True)
    return Status(loaded, True, message, rebuilt, available=True)


def _unloaded_status(data_dir: Path, engine: yaraengine.Engine, state: dict, error: str | None,
                     warning: str | None, rebuilt: bool) -> Status:
    """update(..., load=False): the same messages, without compiling."""
    present = all((rules_dir(data_dir) / f"clamav-gaps-{b}.yar").is_file() for b in MODULE_FOR_BUCKET)
    if not present:
        return Status(None, False, "YARA rules for files too large for ClamAV are missing. "
                                   f"Build them: {_hint()} update-rules")
    count = sum(state.get("counts", {}).values())
    if error:
        return Status(None, False, f"YARA rules for files too large for ClamAV couldn't be built "
                                   f"({error}). The sweep tries again when a file needs them; if "
                                   f"that fails too, those files get the slices only. Retry: "
                                   f"{_hint()} update-rules", available=True)
    word = "rebuilt just now" if rebuilt else "up to date"
    message = (f"YARA rules for files too large for ClamAV: {count} "
               f"signature{'' if count == 1 else 's'}, {word} ({engine.label}).")
    if warning:
        return Status(None, False, message + f" Note: {warning}.", rebuilt, available=True)
    return Status(None, True, message, rebuilt, available=True)

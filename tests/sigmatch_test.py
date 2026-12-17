"""Which signature flagged a file, what it says, and where it matched.

Checked here, against a made-up database folder and made-up files:

  * ClamAV's hex patterns become regular expressions that match the same
    bytes: wildcards, nibbles, gaps, alternatives, negations, boundaries;
  * each kind is found by name and decoded: byte patterns, logical
    signatures (with modifiers and PCRE parts), file hashes, PE section
    hashes, YARA rules, and the kinds that can't be pointed to;
  * the matches' offsets are right, required positions are checked, and
    a logical expression is evaluated on what was found;
  * a part found nowhere in the raw file says why, never "mismatch";
  * .UNOFFICIAL names are looked up in unsigned databases only;
  * without yara-x, a gap of any length (`*`, `{n-}`) is searched in time
    that grows with the file's size, not its square, and gives the same
    matches as Python's re on the whole pattern; a PCRE part with a repeat
    of any length is left unsearched, and says so.

    python3 tests/sigmatch_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import errno  # noqa: E402
import gzip  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import sigmatch, yaraengine  # noqa: E402

# --- ClamAV's folder is read only if it's safe: only root and ClamAV's own accounts can change it --------
# What the signature says, and where it matched, is evidence; a folder you (or anything running as you)
# can write could make it say anything. The scan refuses such a folder (clamd.database_problem); so does
# the lookup. A temporary folder of yours, as below, is one.
with tempfile.TemporaryDirectory() as _d:
    Path(_d, "local.ndb").write_text("Test.Evil:0:*:4556494c\n")
    sig = sigmatch.find(Path(_d), "Test.Evil")
    assert not sig.found and "isn't safe to read" in (sig.note or ""), \
        f"a signature folder anyone but root could change was read: {sig}"
print("signature folder check test passed ✓")
# The rest of this file uses temporary folders of its own, as stand-ins for ClamAV's.
sigmatch.database_problem = lambda folder: None

YARA = yaraengine.find() is not None


def hexs(text: bytes) -> str:
    return text.hex()


def cvd(members: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, text in members.items():
            data = text.encode("latin-1")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return b"ClamAV-VDB:01 Jan 2026:27000:1:90:x:x:x:0".ljust(512, b" ") + gzip.compress(raw.getvalue())


# --- hex patterns as regular expressions ---------------------------------------------------------
def rx(pattern: str) -> re.Pattern:
    return re.compile(sigmatch.to_regex(pattern).encode("latin-1"), re.DOTALL)


assert rx("4142").search(b"xxAB")
assert rx("41??43").search(b"AzC") and not rx("41??43").search(b"AC")
assert rx("4?42").search(b"OB") and not rx("4?42").search(b"PB")      # high nibble 4
assert rx("?142").search(b"aB") and not rx("?142").search(b"bB")      # low nibble 1
assert rx("41{2}44").search(b"AxyD") and not rx("41{2}44").search(b"AxD")
assert rx("41{1-3}44").search(b"AxxxD") and not rx("41{1-3}44").search(b"AxxxxD")
assert rx("41{2-}44").search(b"AxxxxxD") and not rx("41{2-}44").search(b"AxD")
assert rx("41*44").search(b"A" + b"z" * 500 + b"D")
assert rx("41(42|4343)44").search(b"ACCD") and rx("41(42|4343)44").search(b"ABD")
assert rx("41!(42|43)44").search(b"AzD") and not rx("41!(42|43)44").search(b"ABD")
assert rx("41(W)44").search(b"A D") and not rx("41(W)44").search(b"AxD")
assert rx("(B)41424344").search(b"x ABCD") and not rx("(B)41424344").search(b"xABCD")
for bad in ("41{", "41(42", "4x"):
    try:
        sigmatch.to_regex(bad)
    except sigmatch.Untranslatable:
        pass
    else:
        raise AssertionError(bad)
print("hex patterns test passed ✓")

# --- logical expressions ---------------------------------------------------------------------------
ev = sigmatch.evaluate
assert ev("0&1", {0: 1, 1: 2}) and not ev("0&1", {0: 1, 1: 0})
assert ev("0|1", {0: 0, 1: 1}) and not ev("0|1", {})
assert ev("(0|1)&2", {1: 1, 2: 1}) and not ev("(0|1)&2", {2: 1})
assert ev("0>2", {0: 3}) and not ev("0>2", {0: 2})
assert ev("0=0", {}) and not ev("0=0", {0: 1}), "=0: the part must be absent"
assert ev("(0|1|2)>1,2", {0: 1, 1: 1}) and not ev("(0|1|2)>1,2", {0: 5}), "X,Y: at least Y different parts"
assert ev("0&", {0: 1}) is None and ev("0 &? 1", {}) is None, "unreadable: None, never a guess"
print("logical expressions test passed ✓")

# --- a database with every kind, and files for them -----------------------------------------------
PAYLOAD = b"MZ" + b"\0" * 62 + b"..EVILMARKER.." + b"\0" * 100 + b"tail-ABCDEFGH"


def pe(section_data: bytes) -> bytes:
    """A minimal PE file with one section, `.text`, holding section_data."""
    head = bytearray(512)
    head[:2] = b"MZ"
    head[60:64] = (64).to_bytes(4, "little")
    head[64:68] = b"PE\0\0"
    head[64 + 6:64 + 8] = (1).to_bytes(2, "little")         # one section
    head[64 + 20:64 + 22] = (0).to_bytes(2, "little")       # no optional header
    entry = 64 + 24
    head[entry:entry + 8] = b".text\0\0\0"
    head[entry + 16:entry + 20] = len(section_data).to_bytes(4, "little")
    head[entry + 20:entry + 24] = (512).to_bytes(4, "little")
    return bytes(head) + section_data


SECTION = b"section bytes " * 10
whole = PAYLOAD
with tempfile.TemporaryDirectory() as d:
    db = Path(d, "clamav")
    db.mkdir()
    md5_whole = hashlib.md5(whole).hexdigest()
    md5_section = hashlib.md5(SECTION).hexdigest()
    (db / "daily.cvd").write_bytes(cvd({
        "daily.ndb": "\n".join([
            f"Win.Test.Body-1-0:0:*:{hexs(b'EVILMARKER')}",
            f"Win.Test.AtZero-2-0:0:0:{hexs(b'MZ')}",
            f"Win.Test.WrongPlace-3-0:0:5:{hexs(b'EVILMARKER')}",
            f"Html.Test.Norm-4-0:3:*:{hexs(b'nothere')}",
        ]),
        "daily.ldb": "\n".join([
            "Win.Test.Logic-5-0;Engine:51-255,Target:0;0&1;"
            f"{hexs(b'evilmarker')}::i;{hexs(b'tail-')}*{hexs(b'GH')}",
            "Win.Test.Either-6-0;Engine:51-255,Target:0;0|1;"
            f"{hexs(b'absent!')};0/tail-[A-H]{{3}}/",
            "Win.Test.Unread-7-0;Engine:51-255,Target:0;0;0(>>2#hb2#=0)",
            # A part starting with hex digits and an alternation ("ta(il|XX)-") isn't a
            # byte compare, however much "7461(" looks like "0(" at a glance.
            "Win.Test.DigitsFirst-14-0;Engine:51-255,Target:0;0&1;"
            f"{hexs(b'evilmarker')}::i;7461(696c|5858)2d",
        ]),
        "daily.hdb": f"{md5_whole}:{len(whole)}:Win.Test.Hash-8-0\n",
        "daily.mdb": f"{len(SECTION)}:{md5_section}:Win.Test.Section-9-0\n",
        "daily.cbc": "ClamBCaa`|`a`...Win.Test.Bytecode-10-0...\n",
        "daily.imp": "0123456789abcdef0123456789abcdef:12:Win.Test.Imports-11-0\n",
        "daily.yar": 'rule Win_Test_Yara_12 { strings: $a = "ABCDEFGH" condition: $a }\n',
    }))
    (db / "local.ndb").write_text(f"Local.Test-13-0:0:*:{hexs(b'EVILMARKER')}\n")
    sample = Path(d, "sample.bin")
    sample.write_bytes(whole)
    exe = Path(d, "app.exe")
    exe.write_bytes(pe(SECTION))

    def locate(name, path=sample):
        return sigmatch.locate(db, name, path, path.stat().st_size)

    def search_tests():
        sig = locate("Win.Test.Body-1-0")
        assert sig.found and sig.kind == "byte pattern" and sig.database == "daily.cvd/daily.ndb", sig
        [part] = sig.parts
        assert part.searched and part.total == 1 and part.matches[0].offset == whole.index(b"EVILMARKER")
        # The signature's own text is shown with a break in it, so a copy of the output
        # (a note, a chat, a clipboard manager's history) isn't flagged for holding it.
        # The hex beside it stays exact.
        assert "'EVILM·ARKER'" in part.shown and "|EVILM·ARKER" in part.matches[0].preview, part
        assert hexs(b"EVILMARKER") in part.shown and "45 56 49 4c 4d 41 52 4b 45 52" in part.matches[0].preview
        assert locate("Win.Test.AtZero-2-0").parts[0].note is None, "MZ at byte 0, as required"
        assert "not at byte 5" in locate("Win.Test.WrongPlace-3-0").parts[0].note
        norm = locate("Html.Test.Norm-4-0")
        assert "normalised copy" in norm.note and norm.parts[0].note == sigmatch.NOT_IN_RAW, norm
        print("byte pattern test passed ✓")

        logic = locate("Win.Test.Logic-5-0")
        assert logic.kind == "logical" and logic.expression == "0&1" and logic.holds is True, logic
        assert logic.parts[0].modifiers == "i" and logic.parts[0].total == 1, "::i: case doesn't matter"
        assert logic.parts[1].matches[0].offset == whole.index(b"tail-"), logic.parts[1]
        # Every part's text, case aside (::i), is broken wherever it's shown.
        printed = " ".join([p.shown.partition("(text: ")[2] for p in logic.parts]
                           + [m.preview.partition("|")[2] for p in logic.parts for m in p.matches]).lower()
        assert sigmatch.BREAK in printed and not any(t in printed for t in ("evilmarker", "tail-")), printed
        # Overlapping parts: every copy of each is broken, however they overlap.
        broken = sigmatch._break("abcdXbcde ABCD abcde", ["abcde", "abcd", "bcde"]).lower()
        assert not any(n in broken for n in ("abcde", "abcd", "bcde")), broken
        either = locate("Win.Test.Either-6-0")
        assert either.parts[0].total == 0 and either.parts[0].note == sigmatch.NOT_IN_RAW
        assert either.parts[1].kind == "pcre" and either.parts[1].total == 1 and either.holds is True, either
        unread = locate("Win.Test.Unread-7-0")
        assert unread.parts[0].kind == "byte-compare" and unread.holds is None, \
            "a part that can't be searched leaves the expression unevaluated"
        digits = locate("Win.Test.DigitsFirst-14-0")
        assert digits.parts[1].kind == "bytes" and digits.parts[1].searched, digits.parts[1]
        assert digits.parts[1].matches[0].offset == whole.index(b"tail-"), digits.parts[1]
        assert digits.holds is True, "every part searched, so the expression is decided"
        print("logical signature test passed ✓")

        yara = locate("Win_Test_Yara_12")
        assert yara.kind == "YARA" and yara.parts[0].total == 1, yara
        print("YARA rule test passed ✓")

        local = locate("Local.Test-13-0.UNOFFICIAL")
        assert local.found and local.database == "local.ndb", "an .UNOFFICIAL name: the unsigned database"

    if YARA:
        search_tests()
    else:
        print("(yara-x isn't installed: searching falls back to Python's re)")

    h = locate("Win.Test.Hash-8-0")
    assert h.kind == "file hash" and h.parts[0].total == 1 and h.parts[0].matches[0].preview == "the whole file"

    # A file searched where it is (too large to hold) that can't be read to hash it: the part
    # says why, and the whole signature isn't called "changed" for what was a read error.
    real_read_whole = sigmatch.read_whole

    def failing_open(*args, **kwargs):
        raise OSError(errno.EIO, "Input/output error")

    sigmatch.read_whole = lambda size: False
    sigmatch.open = failing_open    # the module's own name for open(): only its reads fail
    try:
        h = sigmatch.locate(db, "Win.Test.Hash-8-0", sample, sample.stat().st_size)
        assert h.parts[0].note == "The file couldn't be read to hash it (Input/output error).", \
            f"a hash part whose file couldn't be read was shown with nothing to say: {h.parts[0].note!r}"
        assert not h.parts[0].searched and not h.parts[0].matches, h.parts[0]
        whole_sha = hashlib.sha256(sample.read_bytes()).hexdigest()
        h = sigmatch.locate(db, "Win.Test.Hash-8-0", sample, sample.stat().st_size, sha256=whole_sha)
        assert h.note != sigmatch.CHANGED, "a read error was reported as the file having changed"
        assert h.note == ("The file couldn't be read again to check it's the content scanned "
                          "(Input/output error), so where its parts match isn't shown."), h.note
        assert not h.parts[0].matches, "nothing shown as matched"
    finally:
        sigmatch.read_whole = real_read_whole
        del sigmatch.open
    print("hash that can't be read test passed ✓")
    s = locate("Win.Test.Section-9-0", exe)
    assert s.kind == "PE section hash" and s.parts[0].matches[0].offset == 512, s
    assert s.parts[0].matches[0].preview == "section .text"
    assert sigmatch.pe_sections(exe.read_bytes()) == [(".text", 512, len(SECTION))]
    assert "isn't a Windows executable" in locate("Win.Test.Section-9-0", sample).parts[0].note
    other = pe(b"other bytes " * 10)
    exe.write_bytes(other)
    assert "No section matches" in locate("Win.Test.Section-9-0", exe).parts[0].note
    exe.write_bytes(pe(SECTION))
    print("hash and section test passed ✓")

    for name, words in (("Win.Test.Bytecode-10-0", "bytecode"), ("Win.Test.Imports-11-0", "import table")):
        sig = locate(name)
        assert sig.found and not sig.parts and words in sig.note, sig
    heur = locate("Heuristics.Broken.Executable")
    assert heur.kind == "built-in heuristic" and not heur.found, heur
    gone = locate("Win.Test.Removed-99-0")
    assert not gone.found and "removed or renamed" in gone.note
    print("kinds that can't be pointed to test passed ✓")

    # Without yara-x: byte patterns with Python's re, modifiers it can't do left unsearched.
    real = yaraengine.find
    yaraengine.find = lambda: None
    try:
        sig = locate("Win.Test.Body-1-0")
        assert sig.parts[0].searched and sig.parts[0].total == 1, sig
        logic = locate("Win.Test.Logic-5-0")
        assert logic.parts[0].total == 1 and logic.holds is True, "::i works with re too"
    finally:
        yaraengine.find = real
    print("without yara-x test passed ✓")

# --- sweep regressions ------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as d:
    db = Path(d, "clamav")
    db.mkdir()
    sample = Path(d, "sample.bin")
    sample.write_bytes(b"head a/b/c path, key::value, YARA-BODY-MARK, tail")
    (db / "daily.cvd").write_bytes(cvd({
        # ClamAV names a YARA match YARA.<rule>; the rule's text has only <rule>.
        "daily.yar": 'rule Example_Rule { strings: $a = "YARA-BODY-MARK" condition: $a }\n',
        # A PCRE part's slashes are escaped, and its regex can hold "::".
        "daily.ldb": "Win.Test.Slash-1-0;Engine:81-255,Target:0;0&1;"
                     f"{hexs(b'head ')};0/a\\/b\\/c/\n"
                     "Win.Test.Colons-2-0;Engine:81-255,Target:0;0&1;"
                     f"{hexs(b'head ')};0/key::value/\n",
        "daily.hdb": "abcd:*:Win.Test.BadHash-3-0\n",   # a malformed hash: 4 hex digits
        "daily.ndb": f"Win.Test.Open-4-0:0:*:{hexs(b'head')}*{hexs(b'never-there')}\n",
    }))
    loc = lambda name: sigmatch.locate(db, name, sample, sample.stat().st_size)  # noqa: E731
    if YARA:
        y = loc("YARA.Example_Rule.UNOFFICIAL")
        assert y.found and y.kind == "YARA" and y.parts[0].total == 1, y
        slash = loc("Win.Test.Slash-1-0")
        assert slash.parts[1].kind == "pcre" and slash.parts[1].total == 1, slash.parts[1]
        assert slash.holds is True, slash
        colons = loc("Win.Test.Colons-2-0")
        assert colons.parts[1].kind == "pcre" and colons.parts[1].modifiers is None, colons.parts[1]
        assert colons.parts[1].total == 1, colons.parts[1]
    bad = loc("Win.Test.BadHash-3-0")
    assert bad.found and "malformed" in bad.parts[0].note, bad
    # Nothing is skipped for being slow: an open-ended gap is searched with or
    # without yara-x, and a slow search is logged with how long it took.
    import logging
    logged = []
    catch = logging.Handler()
    catch.emit = lambda record: logged.append(record.getMessage())
    logging.getLogger("ensign_scan.sigmatch").addHandler(catch)
    real, real_slow = yaraengine.find, sigmatch.SLOW_SEARCH
    sigmatch.SLOW_SEARCH = -1                  # every search counts as slow
    try:
        for engine in ([real] if YARA else []) + [lambda: None]:
            yaraengine.find = engine
            logged.clear()
            gap = loc("Win.Test.Open-4-0")
            assert gap.parts[0].searched and gap.parts[0].total == 0, gap.parts[0]
            assert any(m.startswith("slow signature search: part 0 of Win.Test.Open-4-0 took ")
                       for m in logged), logged
    finally:
        yaraengine.find, sigmatch.SLOW_SEARCH = real, real_slow
        logging.getLogger("ensign_scan.sigmatch").removeHandler(catch)
    # A damaged database: said, never a crash.
    (db / "daily.cvd").write_bytes(b"ClamAV-VDB:x:1:1".ljust(512, b" ") + b"\x1f\x8b not really gzip")
    broken = sigmatch.find(db, "Win.Test.Other-9-0")
    assert not broken.found and "couldn't be read" in broken.note, broken
    whole = cvd({"daily.ndb": __import__("os").urandom(20000).hex()})   # doesn't compress
    (db / "daily.cvd").write_bytes(whole[:len(whole) // 2])                # cut short
    assert "couldn't be read" in sigmatch.find(db, "Win.Test.Other-10-0").note
print("sweep regressions test passed ✓")

# --- yara-x's match cap: said, never a wrong answer -------------------------------------------
if YARA:
    with tempfile.TemporaryDirectory() as d:
        db = Path(d, "clamav")
        db.mkdir()
        sample = Path(d, "repeats.bin")
        pairs = 1_200_000                                   # past the 1,000,000 cap
        sample.write_bytes(b"AB" * pairs + b"ZZ")
        late = 2 * (pairs - 10)                             # a match past the cap
        (db / "daily.cvd").write_bytes(cvd({
            "daily.ldb": f"Win.Test.Present-1-0;Engine:81-255,Target:0;0&1;{hexs(b'AB')};{hexs(b'ZZ')}\n"
                         f"Win.Test.Counted-2-0;Engine:81-255,Target:0;0>2000000;{hexs(b'AB')}\n",
            "daily.ndb": f"Win.Test.Late-3-0:0:{late}:{hexs(b'AB')}\n",
        }))
        loc = lambda name: sigmatch.locate(db, name, sample, sample.stat().st_size)  # noqa: E731
        present = loc("Win.Test.Present-1-0")
        assert present.parts[0].capped and present.parts[0].total == sigmatch.YARA_MATCH_CAP
        assert present.parts[0].note.startswith("Found at least 1,000,000 times"), present.parts[0].note
        assert present.holds is True, "presence alone is still decided: the part was found"
        counted = loc("Win.Test.Counted-2-0")
        assert counted.holds is None and "wasn't decided" in counted.note, (counted.holds, counted.note)
        later = loc("Win.Test.Late-3-0")
        assert later.parts[0].capped and "couldn't be checked" in later.parts[0].note, later.parts[0].note
        assert "Found, but not" not in later.parts[0].note, "never a wrong 'not where required'"
    print("match cap test passed ✓")


# --- without yara-x: gaps of any length, in linear time ---------------------------------------
# An attacker can't choose the signature, but can build a file against the one that flags it:
# AA*BB over a file of AA and no BB made Python's re rescan to the end from every start.
def _search_without_yara(parts: list, data: bytes) -> list:
    real = yaraengine.find
    yaraengine.find = lambda: None
    try:
        sigmatch._search_parts(sigmatch.Signature(name="Test.Gap-1-0", found=True, parts=parts),
                               Path("/nonexistent"), data, None)
    finally:
        yaraengine.find = real
    return parts


def _bytes_part(pattern: str, mods: str | None = None):
    return sigmatch.Part(index=None, kind="bytes", shown="", modifiers=mods, raw={"pattern": pattern})


# Timed in a child process, so the old search can't hold up the suite for hours.
import subprocess  # noqa: E402
import sys  # noqa: E402

ROOT = _Path(__file__).resolve().parent.parent

TIMED = r"""
import sys, time
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from ensign_scan import sigmatch, yaraengine
yaraengine.find = lambda: None
data = b"\xaa" * (4 * 2**20) + b"\xbb"
part = sigmatch.Part(index=None, kind="bytes", shown="", raw={"pattern": sys.argv[2]})
sig = sigmatch.Signature(name="Test.Gap-1-0", found=True, parts=[part])
started = time.monotonic()
sigmatch._search_parts(sig, Path("/nonexistent"), data[:-1] if sys.argv[3] == "absent" else data, None)
print(part.searched, part.total, [(m.offset, m.length) for m in part.matches], round(time.monotonic() - started, 1))
"""
for pattern, ending, want in (("aa*bb", "absent", "True 0 []"),
                              ("aa{2-}bb", "absent", "True 0 []"),
                              ("aa*bb", "present", f"True 1 [(0, {4 * 2**20 + 1})]"),
                              ("aa{3-}aa*bb", "present", f"True 1 [(0, {4 * 2**20 + 1})]")):
    try:
        done = subprocess.run([sys.executable, "-I", "-c", TIMED, str(ROOT), pattern, ending],
                              capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"{pattern} over 4 MiB without yara-x took over 60 s: the gap of any "
                             f"length is searched in quadratic time") from None
    assert done.returncode == 0, done.stderr
    assert done.stdout.rsplit(" ", 1)[0] == want, (pattern, ending, done.stdout)
print("gap of any length, linear time test passed ✓")

# The same matches as Python's re over the whole pattern, on data small enough for it.
import random  # noqa: E402

FRAGMENTS = ["aa", "bb", "ab", "ba", "??", "a?", "?b", "(aa|bb)", "(ab|a?)", "!(aa)", "{2}", "{1-3}",
             "{0-2}", "*", "{2-}", "{0-}"]


def _random_pattern(rng: random.Random) -> str:
    out = [rng.choice(["aa", "bb", "ab", "(aa|bb)", "a?"])]
    for _ in range(rng.randint(1, 6)):
        token = rng.choice(FRAGMENTS)
        if token.startswith(("{", "*")) and out[-1].startswith(("{", "*")):
            continue   # ClamAV gaps sit between bytes
        out.append(token)
    if out[-1].startswith(("{", "*")):
        out.append(rng.choice(["aa", "bb", "a?"]))
    return "".join(out)


def _compare(cases: int, seed: int) -> None:
    rng = random.Random(seed)
    for case in range(cases):
        pattern = _random_pattern(rng)
        alphabet = rng.choice([b"\xaa\xbb", b"\xaa\xbb\xab\xba", bytes([0xaa, 0xbb, 0xa0, 0x0b])])
        data = bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 2048)))
        mods = rng.choice([None, "i"])
        flags = re.DOTALL | (re.IGNORECASE if mods else 0)
        want = [(m.start(), m.end() - m.start())
                for m in re.compile(sigmatch.to_regex(pattern).encode("latin-1"), flags).finditer(data)]
        [part] = _search_without_yara([_bytes_part(pattern, mods)], data)
        got = [(m.offset, m.length) for m in part.matches]
        assert part.searched, (case, pattern, part.note)
        assert part.total == len(want) and got == sorted(set(want))[:sigmatch.MAX_MATCHES], \
            f"case {case} (seed {seed}): {pattern!r} on {data.hex()!r}: {got[:5]} != {want[:5]}"


_compare(400, seed=13)
print("same matches as re test passed ✓")

# Two shapes the linear search can't split are left unsearched and say why, never searched
# the slow way or dropped: a gap of any length inside an alternative, and a word boundary
# right before one.
nested = _bytes_part("aa(bb*cc|dd)ee")
boundary = _bytes_part("aa(B)*bb")
_search_without_yara([nested, boundary], b"\xaa\xbb\xcc\xee\xaa\xbb")
assert not nested.searched and "inside an alternative" in (nested.note or ""), nested
assert not boundary.searched and "word boundary" in (boundary.note or ""), boundary
print("unsplittable patterns test passed ✓")

# A PCRE part is the signature's own regular expression: one with a repeat of any length
# (.*, +, {n,}) is left unsearched without yara-x, and says so; a bounded one is searched.
pcre_open = sigmatch.Part(index=0, kind="pcre", shown="", raw={"pcre": "aa.*bb", "flags": ""})
pcre_plus = sigmatch.Part(index=1, kind="pcre", shown="", raw={"pcre": "(?:ab)+c", "flags": ""})
pcre_bounded = sigmatch.Part(index=2, kind="pcre", shown="", raw={"pcre": "aa.{0,4}bb", "flags": ""})
_search_without_yara([pcre_open, pcre_plus, pcre_bounded], b"xxaa12bbxx")
for open_part in (pcre_open, pcre_plus):
    assert not open_part.searched and "repeat of any length" in (open_part.note or ""), \
        f"a PCRE part with a repeat of any length was searched with re: {open_part.raw['pcre']}"
assert pcre_bounded.searched and pcre_bounded.total == 1, pcre_bounded
print("PCRE repeat of any length test passed ✓")

print("\nAll signature tests passed ✓")

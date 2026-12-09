"""Split archives: telling a part of one from its own bytes (splitparts.py).

Every archive here is built in the test, header by header: none is a real
archive, and nothing is committed.
"""
import os
import sys
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ensign_scan import splitparts  # noqa: E402

SIG5, SIG4 = b"Rar!\x1a\x07\x01\x00", b"Rar!\x1a\x07\x00"


def vint(n: int) -> bytes:
    out = bytearray()
    while True:
        out.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
        n >>= 7
        if not n:
            return bytes(out)


def rar5(archive_flags: int, htype: int = 1, crc_ok: bool = True) -> bytes:
    """A RAR 5 signature and main header (or a header of `htype`)."""
    body = vint(htype) + vint(0) + vint(archive_flags)
    header = vint(len(body)) + body
    crc = zlib.crc32(header) ^ (0 if crc_ok else 1)
    return SIG5 + crc.to_bytes(4, "little") + header


def rar4(flags: int, crc_ok: bool = True) -> bytes:
    """A RAR 3/4 signature and main header."""
    rest = bytes([0x73]) + flags.to_bytes(2, "little") + (13).to_bytes(2, "little") + b"\0" * 6
    crc = (zlib.crc32(rest) & 0xFFFF) ^ (0 if crc_ok else 1)
    return SIG4 + crc.to_bytes(2, "little") + rest


def check(data: bytes, chunk: int = 1 << 20):
    found = splitparts.RarFinder()
    for i in range(0, len(data), chunk):
        found.feed(data[i:i + chunk])
    return found.finish()


VOLUME, PLAIN = 0x0001, 0x0000
body = b"compressed data " * 100

assert check(rar5(VOLUME) + body) == splitparts.SPLIT_RAR, "a RAR 5 part"
assert check(rar5(VOLUME | 0x0002) + body) == splitparts.SPLIT_RAR, "a later RAR 5 part (numbered)"
assert check(rar5(PLAIN) + body) is None, "a whole RAR 5 archive"
assert check(rar4(VOLUME | 0x0100) + body) == splitparts.SPLIT_RAR, "a first RAR 3/4 part"
assert check(rar4(VOLUME) + body) == splitparts.SPLIT_RAR, "a later RAR 3/4 part"
assert check(rar4(PLAIN) + body) is None, "a whole RAR 3/4 archive"
assert check(b"") is None and check(b"no archive here") is None
print("RAR parts test passed ✓")

# A self-extracting first part: a program, then the archive.
program = b"\x7fELF" + os.urandom(300_000)
assert check(program + rar5(VOLUME) + body) == splitparts.SPLIT_RAR, "a part after a program"
assert check(b"MZ" + os.urandom(300_000) + rar4(VOLUME) + body) == splitparts.SPLIT_RAR
assert check(program + rar5(PLAIN) + body) is None, "a self-extracting archive that isn't split"
print("self-extracting part test passed ✓")

# Cut by a chunk boundary anywhere, in the signature or in the header.
data = b"x" * 1000 + rar5(VOLUME) + body
for cut in range(995, 1000 + len(rar5(VOLUME)) + 2):
    found = splitparts.RarFinder()
    found.feed(data[:cut])
    found.feed(data[cut:])
    assert found.finish() == splitparts.SPLIT_RAR, f"cut at byte {cut}"
assert check(data, chunk=1) == splitparts.SPLIT_RAR, "one byte at a time"
# The archive's header right at the end of the file.
assert check(b"x" * 10 + rar5(VOLUME)) == splitparts.SPLIT_RAR
print("chunk boundary test passed ✓")

# A signature with no real header after it (a constant in a program, say,
# or planted): not an archive that can be unpacked, so nothing there. At
# the very start, though, the file says it's a RAR: one whose header can't
# be read isn't scanned, and is said so.
assert check(b"x" * 50 + rar5(VOLUME, crc_ok=False) + body) is None, "a bad checksum mid-file"
assert check(b"x" * 50 + SIG4 + b"\0" * 40) is None
assert check(rar5(VOLUME, crc_ok=False) + body) == splitparts.BAD_RAR, "a bad checksum at the start"
assert check(rar4(VOLUME, crc_ok=False)) == splitparts.BAD_RAR
assert check(SIG5 + b"\0\0\0\0" + b"\xff" * 60) == splitparts.BAD_RAR, "a number that never ends"
assert check(SIG5 + b"\1\2") == splitparts.BAD_RAR, "cut short at the start"
# A fake first, a real part further on: the part counts.
assert check(b"x" + rar5(VOLUME, crc_ok=False) + b"y" * 100 + rar5(VOLUME)) == splitparts.SPLIT_RAR
# A RAR 5 archive whose file list is encrypted starts with an encryption
# header, not the main one: ClamAV's encrypted alert reports it.
assert check(rar5(0, htype=4) + body) is None, "an encrypted file list"
print("no real header test passed ✓")

# Many planted signatures: still read once, without slowing to a crawl.
planted = (b"Rar!\x1a\x07\x00" + b"\0" * 9) * 200_000   # about 3 MiB of them
start = time.monotonic()
assert check(b"x" + planted) is None
took = time.monotonic() - start
assert took < 30, f"{took:.1f} s for 200,000 planted signatures"
print(f"planted signatures test passed ✓ ({took:.1f} s)")

print("\nAll split-part tests passed ✓")

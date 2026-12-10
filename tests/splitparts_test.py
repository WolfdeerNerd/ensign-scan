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


def rar5_long(archive_flags: int, extra: int) -> bytes:
    """A RAR 5 main header with an `extra`-byte extra area after its flags."""
    body = vint(1) + vint(0x0001) + vint(extra) + vint(archive_flags) + b"\0" * extra
    header = vint(len(body)) + body
    return SIG5 + zlib.crc32(header).to_bytes(4, "little") + header


def rar4(flags: int, crc_ok: bool = True, size: int = 13) -> bytes:
    """A RAR 3/4 signature and main header (`size` bytes long: a comment in it, say)."""
    rest = bytes([0x73]) + flags.to_bytes(2, "little") + size.to_bytes(2, "little") + b"\0" * (size - 7)
    crc = (zlib.crc32(rest) & 0xFFFF) ^ (0 if crc_ok else 1)
    return SIG4 + crc.to_bytes(2, "little") + rest


def check(data: bytes, chunk: int = 1 << 20):
    found = splitparts.PartFinder(read=lambda at, n: data[at:at + n])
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
# A main header longer than the bytes read with the signature (a comment in
# an old archive, or filler): read in full, as long as it says it is.
assert check(program + rar5_long(VOLUME, 2000) + body) == splitparts.SPLIT_RAR, "a 2 KiB RAR 5 header"
assert check(program + rar4(VOLUME, size=3000) + body) == splitparts.SPLIT_RAR, "a 3,000-byte RAR 3/4 header"
assert check(rar4(VOLUME, size=3000) + body) == splitparts.SPLIT_RAR, "at the start"
assert check(program + rar5_long(PLAIN, 2000) + body) is None
assert check(program + rar5_long(VOLUME, 2000)[:500]) == splitparts.UNCHECKED_RAR, "cut off by the end of the file"
print("self-extracting part test passed ✓")

# Cut by a chunk boundary anywhere, in the signature or in the header.
data = b"x" * 1000 + rar5(VOLUME) + body
for cut in range(995, 1000 + len(rar5(VOLUME)) + 2):
    found = splitparts.PartFinder(read=lambda at, n: data[at:at + n])
    found.feed(data[:cut])
    found.feed(data[cut:])
    assert found.finish() == splitparts.SPLIT_RAR, f"cut at byte {cut}"
assert check(data, chunk=1) == splitparts.SPLIT_RAR, "one byte at a time"
# The archive's header right at the end of the file.
assert check(b"x" * 10 + rar5(VOLUME)) == splitparts.SPLIT_RAR
print("chunk boundary test passed ✓")

# A signature with no real header after it (a constant in a program, say,
# or planted): headers that don't say "part" are ignored, checked or not.
assert check(b"x" * 50 + rar5(PLAIN, crc_ok=False) + body) is None, "not a part, mid-file"
assert check(b"x" * 50 + SIG4 + b"\0" * 40) is None
# One that says "part" is checked in full: one that doesn't check out may
# be a part all the same, so the file isn't called whole, wherever it is.
assert check(b"x" * 50 + rar5(VOLUME, crc_ok=False) + body) == splitparts.UNCHECKED_RAR, "mid-file"
assert check(rar5(VOLUME, crc_ok=False) + body) == splitparts.UNCHECKED_RAR, "at the start"
assert check(rar4(VOLUME, crc_ok=False)) == splitparts.UNCHECKED_RAR
# At the very start, the file says it's a RAR: no header there at all.
assert check(SIG5 + b"\0\0\0\0" + b"\xff" * 60) == splitparts.BAD_RAR, "a number that never ends"
assert check(SIG5 + b"\1\2") == splitparts.BAD_RAR, "cut short at the start"
# A RAR 5 archive whose file list is encrypted starts with an encryption
# header, not the main one: ClamAV's encrypted alert reports it.
assert check(rar5(0, htype=4) + body) is None, "an encrypted file list"
print("no real header test passed ✓")

# Many planted signatures: still read once, without slowing to a crawl.
planted = (b"Rar!\x1a\x07\x00" + b"\0" * 9) * 200_000   # about 3 MiB of them
start = time.monotonic()
assert check(b"x" + planted) is None
# Planted ones that each say "part", with the longest header: the first
# decides (it can't be checked), so one full read, not 200,000.
fake = rar4(VOLUME, crc_ok=False, size=0xFFFF)[:16]
assert check(b"x" + fake * 200_000) == splitparts.UNCHECKED_RAR
took = time.monotonic() - start
assert took < 30, f"{took:.1f} s for 200,000 planted signatures"
print(f"planted signatures test passed ✓ ({took:.1f} s)")


# --- split ZIP and 7z sets ---------------------------------------------------------------------
import io  # noqa: E402
import struct  # noqa: E402
import zipfile  # noqa: E402


def whole_zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("note.txt", "Example text. " * 200)
    return out.getvalue()


def as_last_part(data: bytes, disk: int) -> bytes:
    """The same zip, its end record saying it's disk `disk` of a set."""
    at = data.rfind(b"PK\x05\x06")
    return data[:at + 4] + struct.pack("<HH", disk, disk) + data[at + 8:]


z = whole_zip()
assert check(z) is None, "a whole zip"
assert check(b"PK\x07\x08" + z) == splitparts.SPLIT_ZIP, "the first part: the split marker at the start"
assert check(as_last_part(z, 3)) == splitparts.SPLIT_ZIP, "the last part: its end record says disk 3"
assert check(as_last_part(z, 3), chunk=7) == splitparts.SPLIT_ZIP, "read in small pieces"
# The end record is the last "PK 05 06" whose comment runs exactly to the
# end of the file, as ZIP tools look for it. One planted in the comment
# that also ends the file is taken, as they'd take it: it can only make the
# file a part (not fully scanned), never whole.
with_comment = z[:-2] + struct.pack("<H", 22) + b"PK\x05\x06" + struct.pack("<HH", 5, 5) + b"\0" * 14
assert check(with_comment) == splitparts.SPLIT_ZIP, "a planted end record that ends the file"
assert check(b"data PK\x05\x06\x02\x00 more data" + b"x" * 100) is None, "a planted record mid-file"
comment_with_record = z[:-2] + struct.pack("<H", 30) + b"PK\x05\x06\x02\x00" + b"c" * 24
assert check(comment_with_record) is None, "a record in the comment that doesn't end the file"
# ZIP64: the disk count is in the ZIP64 locator.
locator = b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 4)
eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
assert check(b"x" * 50 + locator + eocd) == splitparts.SPLIT_ZIP, "ZIP64, 4 disks"
locator1 = b"PK\x06\x07" + struct.pack("<IQI", 0, 0, 1)
assert check(b"x" * 50 + locator1 + eocd) is None, "ZIP64, one disk"
print("split zip test passed ✓")


def sevenz(next_offset: int, next_size: int, crc_ok: bool = True) -> bytes:
    rest = struct.pack("<QQI", next_offset, next_size, 0)
    crc = zlib.crc32(rest) ^ (0 if crc_ok else 1)
    return b"7z\xbc\xaf\x27\x1c" + bytes([0, 4]) + struct.pack("<I", crc) + rest


data = b"packed" * 100
assert check(sevenz(len(data), 20) + data + b"h" * 20) is None, "a whole 7z: its index ends at its end"
assert check(sevenz(4_000_000, 300) + data) == splitparts.SPLIT_7Z, "the first piece: its index is past its end"
assert check(sevenz(10, 2, crc_ok=False) + data) == splitparts.BAD_7Z, "a start header that doesn't check out"
assert check(b"x" + sevenz(4_000_000, 300)) is None, "only at the start of a file"
print("split 7z test passed ✓")

# --- the parts in between: by name --------------------------------------------------------------
for name in ("archive.z01", "archive.Z17", "archive.r00", "archive.r99", "archive.7z.002",
             "archive.zip.001", "archive.rar.010", "ARCHIVE.7Z.123"):
    said = splitparts.by_name(name)
    assert said is not None and said.startswith("named like a part of a split archive"), (name, said)
for name in ("archive.zip", "archive.rar", "archive.7z", "notes.001", "archive.z1", "archive.r100",
             "archive.7z.02", "archive.zip.0001", "readme.txt", "z01", ".r00x"):
    assert splitparts.by_name(name) is None, name
assert "(.7z.002)" in splitparts.by_name("a.b.7z.002"), "the name's ending is given"
print("split part names test passed ✓")

print("\nAll split-part tests passed ✓")

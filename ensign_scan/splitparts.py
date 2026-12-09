"""Telling a part of a split (multi-volume) archive from its own bytes.

A split archive is one archive cut into parts. Ensign hands ClamAV one file
at a time, so ClamAV never has the other parts: a file inside the archive
that runs across parts can't be unpacked, and ClamAV still answers "OK" for
each part. A part is not fully scanned, never clean.

RAR: every part says it's a part, in the main header right after the RAR
signature ("Rar!" 1A 07, then 01 00 for RAR 5 or 00 for RAR 3/4): its flags
have bit 0x0001 set. The signature can be anywhere: the first part of a
self-extracting set is a program with the archive after it. So the whole
file is watched as it's read for its hash (scanner.py, fsutil.sha256_fd),
and each signature's header is checked, checksum first. Only a header whose
checksum matches is a header: anything else is a constant in a program,
or planted, and no RAR tool could open an archive there. A file that
starts with the signature claims to be a RAR, though: when its header
can't be read and checked, it may be a part, so it isn't called whole.
(That includes an old RAR 1.5 or 2.x archive whose main header holds a
comment longer than the bytes read here.)

Split ZIP: the first part starts with the split marker "PK 07 08"; the
last part ends with the archive's end record, whose disk number isn't 0.
Split 7z: 7-Zip cuts the archive into raw pieces; the first piece starts
with the 7z start header, whose index lies past the end of the piece. The
pieces in between have no structure at all; they're told by their names
only (by_name).

Everything read here comes from a file that may be hostile: fixed-size
fields only, numbers bounded, no allocation that grows with the file.
"""
from __future__ import annotations

import re
import zlib

SPLIT_RAR = ("part of a split (multi-volume) RAR archive: ClamAV scans each part on its own, "
             "so a file that runs across parts can't be unpacked")
BAD_RAR = ("starts as a RAR archive, but Ensign couldn't read its header to tell whether it's "
           "a part of a split archive")

SPLIT_ZIP = ("part of a split ZIP archive: ClamAV scans each part on its own, so a file that "
             "runs across parts can't be unpacked")
SPLIT_7Z = ("a 7z archive cut short: its index is past the end of the file, so it's a piece of a "
            "split archive (or damaged), and ClamAV can't unpack what's in the other pieces")
BAD_7Z = ("starts as a 7z archive, but Ensign couldn't check its start header to tell whether "
          "it's whole")

_SIG = b"Rar!\x1a\x07"                  # both formats start so
_SIG5, _SIG4 = _SIG + b"\x01\x00", _SIG + b"\x00"
_AFTER = 64                             # bytes read after a signature for its header
_KEEP = len(_SIG5) + _AFTER - 1         # carried over from one chunk to the next
_VOLUME = 0x0001                        # "this archive is a part", in both formats
_MAIN5, _ENCRYPTION5 = 1, 4             # RAR 5 header types
_MAIN4 = 0x73                           # RAR 3/4 main header type
_VINT_BYTES = 10                        # a RAR 5 number is at most this long


def _vint(b: bytes, i: int) -> tuple[int, int] | None:
    """A RAR 5 variable-length number at b[i]: (value, next index), or None
    if it runs past `b` or past its 10 bytes."""
    value = 0
    for n in range(_VINT_BYTES):
        if i >= len(b):
            return None
        c = b[i]
        i += 1
        value |= (c & 0x7F) << (7 * n)
        if not c & 0x80:
            return value, i
    return None


def _header(b: bytes) -> bool | str | None:
    """What the bytes after a signature (`b`: the signature and up to 64
    more) say: True for a part, False for a whole archive, "encrypted" for
    a RAR 5 file list that's encrypted, None if they aren't a header."""
    if b.startswith(_SIG5):
        i = len(_SIG5)
        if len(b) < i + 4:
            return None
        crc, i = int.from_bytes(b[i:i + 4], "little"), i + 4
        start = i
        size = _vint(b, i)
        if size is None:
            return None
        end = size[1] + size[0]
        if end > len(b) or zlib.crc32(b[start:end]) != crc:
            return None
        fields = b[start:end]
        htype = _vint(fields, size[1] - start)
        if htype is None:
            return None
        if htype[0] == _ENCRYPTION5:
            return "encrypted"
        if htype[0] != _MAIN5:
            return None
        hflags = _vint(fields, htype[1])
        if hflags is None:
            return None
        i = hflags[1]
        if hflags[0] & 0x0001:   # an extra area: its size comes first
            extra = _vint(fields, i)
            if extra is None:
                return None
            i = extra[1]
        if hflags[0] & 0x0002:   # a data area's size (a main header has none; skipped if present)
            data = _vint(fields, i)
            if data is None:
                return None
            i = data[1]
        flags = _vint(fields, i)
        if flags is None:
            return None
        return bool(flags[0] & _VOLUME)
    if b.startswith(_SIG4):
        i = len(_SIG4)
        if len(b) < i + 7:
            return None
        crc = int.from_bytes(b[i:i + 2], "little")
        htype, flags = b[i + 2], int.from_bytes(b[i + 3:i + 5], "little")
        size = int.from_bytes(b[i + 5:i + 7], "little")
        if htype != _MAIN4 or size < 7 or i + size > len(b):
            return None
        if zlib.crc32(b[i + 2:i + size]) & 0xFFFF != crc:
            return None
        return bool(flags & _VOLUME)
    return None


_ZIP_SPLIT_MARK = b"PK\x07\x08"          # the first part of a split ZIP starts so
_ZIP_END = b"PK\x05\x06"                 # the end record, 22 bytes plus its comment
_ZIP64_LOCATOR = b"PK\x06\x07"           # 20 bytes, right before the end record
_ZIP_END_REACH = 22 + 0xFFFF + 20         # the end record, its longest comment, the locator
_7Z_SIG = b"7z\xbc\xaf\x27\x1c"           # then a 32-byte start header in all


def _zip_end_split(tail: bytes) -> bool:
    """Whether a file's last bytes (`tail`) end with a ZIP end record that
    says the archive is split. The record is the last "PK 05 06" whose
    comment length runs exactly to the end of the file, as ZIP tools find
    it. Its "number of this disk" isn't 0 in the last part of a set; in a
    ZIP64 archive (0xFFFF there) the locator before it gives the number of
    disks."""
    at = tail.rfind(_ZIP_END)
    while at >= 0:
        if at + 22 <= len(tail) and at + 22 + int.from_bytes(tail[at + 20:at + 22], "little") == len(tail):
            disk, start_disk = int.from_bytes(tail[at + 4:at + 6], "little"), \
                int.from_bytes(tail[at + 6:at + 8], "little")
            loc = at - 20
            if 0xFFFF in (disk, start_disk) and loc >= 0 and tail[loc:loc + 4] == _ZIP64_LOCATOR:
                z64_disk = int.from_bytes(tail[loc + 4:loc + 8], "little")
                disks = int.from_bytes(tail[loc + 16:loc + 20], "little")
                return z64_disk != 0 or disks > 1
            return disk != 0 or start_disk != 0
        at = tail.rfind(_ZIP_END, 0, at)
    return False


def _7z_start(head: bytes, size: int) -> str | None:
    """A 7z archive's start header (`head`: the file's first 32 bytes): its
    checksum, and whether the index it points to lies within the file."""
    if not head.startswith(_7Z_SIG):
        return None
    if len(head) < 32 or zlib.crc32(head[12:32]) != int.from_bytes(head[8:12], "little"):
        return BAD_7Z
    next_offset = int.from_bytes(head[12:20], "little")
    next_size = int.from_bytes(head[20:28], "little")
    return SPLIT_7Z if 32 + next_offset + next_size > size else None


# The parts of a split set that have nothing in them to go on: a split
# ZIP's .z01-.z99, old RAR naming's .r00-.r99, and 7-Zip's numbered pieces
# of a 7z, ZIP or RAR (name.7z.002). Only ever a reason to look: a name is
# whoever made the file's choice, so it never clears one. A bare .001 isn't
# included: too many other things use it.
_PART_NAME = re.compile(r"(\.(?:z\d{2}|r\d{2}|(?:7z|zip|rar)\.\d{3}))\Z", re.IGNORECASE)


def by_name(name: str) -> str | None:
    """Why a file is a part of a split archive by its name (just the file's
    name, not its folders), or None."""
    m = _PART_NAME.search(name)
    if m is None:
        return None
    return (f"named like a part of a split archive ({m.group(1)}): ClamAV scans each part on its "
            f"own, so a file that runs across parts can't be unpacked")


class PartFinder:
    """Watches a file's bytes, in order, for signs it's a part of a split
    archive: a RAR part anywhere in it, a split ZIP's first or last part,
    a 7z cut short. feed() each chunk as it's read, then finish()."""

    def __init__(self) -> None:
        self._tail = b""       # the last bytes of the chunks so far, for a signature cut by a boundary
        self._seen = 0         # bytes fed so far
        self._done: set[int] = set()   # signature offsets already judged
        self._split = False
        self._bad_start = False
        self._head = b""       # the file's first 32 bytes
        self._end = b""        # its last bytes, enough for a ZIP end record

    def _judge(self, at: int, b: bytes, final: bool) -> bool:
        """Judge the signature at file offset `at` (b starts there). False
        if more bytes are needed first."""
        if not final and len(b) < len(_SIG5) + _AFTER:
            return False
        said = _header(b[:len(_SIG5) + _AFTER])
        if said is True:
            self._split = True
        elif said is None and at == 0:
            self._bad_start = True
        return True

    def _scan(self, buf: bytes, base: int, final: bool) -> None:
        i = buf.find(_SIG)
        while i >= 0:
            at = base + i
            if at not in self._done and self._judge(at, buf[i:i + len(_SIG5) + _AFTER], final):
                self._done.add(at)
            i = buf.find(_SIG, i + 1)
        # Only offsets still in the carried-over tail can come up again.
        self._done = {at for at in self._done if at >= base + len(buf) - _KEEP}

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        if len(self._head) < 32:
            self._head += chunk[:32 - len(self._head)]
        self._end = (self._end + chunk)[-_ZIP_END_REACH:]
        if self._split:
            self._seen += len(chunk)
            return
        buf = self._tail + chunk
        base = self._seen - len(self._tail)
        self._scan(buf, base, final=False)
        self._seen += len(chunk)
        self._tail = buf[-_KEEP:]

    def finish(self) -> str | None:
        """Why the file is a part (SPLIT_RAR, SPLIT_ZIP, SPLIT_7Z), or why it
        can't be told (BAD_RAR, BAD_7Z); None if it's none of these."""
        if not self._split:
            self._scan(self._tail, self._seen - len(self._tail), final=True)
        if self._split:
            return SPLIT_RAR
        if self._head.startswith(_ZIP_SPLIT_MARK) or _zip_end_split(self._end):
            return SPLIT_ZIP
        seven = _7z_start(self._head, self._seen)
        if seven is not None:
            return seven
        return BAD_RAR if self._bad_start else None

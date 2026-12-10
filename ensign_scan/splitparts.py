"""Telling a part of a split (multi-volume) archive from its own bytes.

A split archive is one archive cut into parts. Ensign hands ClamAV one file
at a time, so ClamAV never has the other parts: a file inside the archive
that runs across parts can't be unpacked, and ClamAV still answers "OK" for
each part. A part is not fully scanned, never clean.

RAR: every part says it's a part, in the main header right after the RAR
signature ("Rar!" 1A 07, then 01 00 for RAR 5 or 00 for RAR 3/4): its flags
have bit 0x0001 set. The signature can be anywhere: the first part of a
self-extracting set is a program with the archive after it. So the whole
file is watched as it's read for its hash (scanner.py, fsutil.sha256_fd).
After each signature, the header's type and flags are read. A header that
isn't a main header, or doesn't say "part", can't make the file a part,
and is left alone (it may be a constant in a program, or planted). One
that says "part" is read whole from the file, however long it says it is
(a comment can make an old archive's header long; so can filler), and its
checksum checked: it matches, a part; it doesn't, or the header runs off
the end of the file, the file may still be a part, and isn't called whole.
The first such header decides, so a file full of planted ones costs one
read. A file that starts with the signature claims to be a RAR: with no
main header readable there, it isn't called whole either.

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
UNCHECKED_RAR = ("holds a RAR header saying it's a part of a split archive, but the header "
                 "couldn't be checked, so it may be one")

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
_MAX_HEADER5 = 0x200000                 # unrar reads no RAR 5 header longer (2 MiB)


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


def _peek(b: bytes) -> tuple[str, int, int, int] | str | None:
    """What the bytes after a signature (`b`: the signature and up to 64
    more) say, unchecked: ("part", where the header's checksum is, where
    the bytes it covers start, how many) for a main header with the part
    flag set; "whole" for a main header without it; "encrypted" for a RAR 5
    file list that's encrypted; None if they aren't a main header.

    Only the type and flags are read here, from the first bytes: a header
    that says "part" is then read whole and checked (PartFinder), however
    long it says it is. One that doesn't can't make the file a part, so it
    needs no check."""
    if b.startswith(_SIG5):
        start = len(_SIG5) + 4                 # after the header's CRC32
        size = _vint(b, start)
        if size is None:
            return None
        htype = _vint(b, size[1])
        if htype is None:
            return None
        if htype[0] == _ENCRYPTION5:
            return "encrypted"
        if htype[0] != _MAIN5:
            return None
        hflags = _vint(b, htype[1])
        if hflags is None:
            return None
        i = hflags[1]
        for present in (0x0001, 0x0002):       # an extra area's size, then a data area's
            if hflags[0] & present:
                skip = _vint(b, i)
                if skip is None:
                    return None
                i = skip[1]
        flags = _vint(b, i)
        if flags is None:
            return None
        if not flags[0] & _VOLUME:
            return "whole"
        return "part", len(_SIG5), start, size[1] - start + size[0]
    if b.startswith(_SIG4):
        i = len(_SIG4)
        if len(b) < i + 7:
            return None
        htype, flags = b[i + 2], int.from_bytes(b[i + 3:i + 5], "little")
        size = int.from_bytes(b[i + 5:i + 7], "little")
        if htype != _MAIN4 or size < 7:
            return None
        if not flags & _VOLUME:
            return "whole"
        return "part", i, i + 2, size - 2
    return None


def _checks_out(header: bytes, kind5: bool) -> bool:
    """Whether a whole header (from its checksum field on) checks out."""
    if kind5:
        return len(header) >= 4 and zlib.crc32(header[4:]) == int.from_bytes(header[:4], "little")
    return len(header) >= 2 and zlib.crc32(header[2:]) & 0xFFFF == int.from_bytes(header[:2], "little")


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

    def __init__(self, read) -> None:
        # read(offset, length) -> bytes: the file's bytes at an offset (os.pread),
        # for a header longer than the bytes kept here.
        self._read = read
        self._tail = b""       # the last bytes of the chunks so far, for a signature cut by a boundary
        self._seen = 0         # bytes fed so far
        self._done: set[int] = set()   # signature offsets already judged
        self._split: str | None = None   # SPLIT_RAR or UNCHECKED_RAR, once decided
        self._bad_start = False
        self._head = b""       # the file's first 32 bytes
        self._end = b""        # its last bytes, enough for a ZIP end record

    def _judge(self, at: int, b: bytes, final: bool) -> bool:
        """Judge the signature at file offset `at` (b starts there). False
        if more bytes are needed first."""
        if not final and len(b) < len(_SIG5) + _AFTER:
            return False
        said = _peek(b[:len(_SIG5) + _AFTER])
        if isinstance(said, tuple):
            # It says it's a part: read the whole header, however long it
            # says it is, and check it. The first one decides, so a file
            # full of planted ones costs one read, not one each.
            _kind, crc_at, start, length = said
            if b.startswith(_SIG5) and length > _MAX_HEADER5:
                self._split = UNCHECKED_RAR
                return True
            header = self._read(at + crc_at, start - crc_at + length)
            ok = len(header) == start - crc_at + length and _checks_out(header, b.startswith(_SIG5))
            self._split = SPLIT_RAR if ok else UNCHECKED_RAR
        elif said is None and at == 0:
            self._bad_start = True
        return True

    def _scan(self, buf: bytes, base: int, final: bool) -> None:
        i = buf.find(_SIG)
        while i >= 0:
            at = base + i
            if at not in self._done and self._judge(at, buf[i:i + len(_SIG5) + _AFTER], final):
                self._done.add(at)
            if self._split:
                return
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
            return self._split
        if self._head.startswith(_ZIP_SPLIT_MARK) or _zip_end_split(self._end):
            return SPLIT_ZIP
        seven = _7z_start(self._head, self._seen)
        if seven is not None:
            return seven
        return BAD_RAR if self._bad_start else None

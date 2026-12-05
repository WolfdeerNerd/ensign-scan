"""Command history files, read as the commands in them.

A shell's history file (bash, zsh, fish) records commands; it doesn't run
them. When a signature matches one, what matters is which command it's in,
and whether you ran that command knowingly (a search, a test, something
pasted to study) or not (then the file is evidence of what ran as you).
triage shows the commands a match is in; tools/scrub-history removes
commands. Both split the file the same way, here.

Where one command ends and the next begins is exact when the file marks it:
bash with timestamps (HISTTIMEFORMAT: a "#<seconds>" line before each),
zsh's extended history (": <seconds>:<duration>;"), and fish. Plain bash
and zsh history is one line per command, which a multi-line command breaks,
so its edges are a guess, and said to be.

A time recorded in the file is the shell's own record, which anything
running as you can edit: a hint, never proof.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

# Files a shell or an interactive program keeps its command history in.
NAMES = frozenset({".bash_history", ".zsh_history", ".histfile", ".sh_history", ".python_history",
                   ".node_repl_history", ".psql_history", ".mysql_history", ".sqlite_history",
                   ".irb_history", ".Rhistory", "fish_history"})

_BASH_STAMP = re.compile(rb"#(\d{9,11})")
_ZSH_EXTENDED = re.compile(rb": (\d{9,11}):\d+;")
_FISH_WHEN = re.compile(rb"  when: (\d{9,11})")


def is_history(path: str) -> bool:
    return os.path.basename(path) in NAMES


@dataclass
class Command:
    start: int              # byte offset in the file of its first byte (a timestamp line included)
    end: int                # one past its last byte
    when: int | None        # seconds since 1970, as the file records it


@dataclass
class Split:
    commands: list[Command]
    exact: bool             # the file marks where each command starts (see the module's notes)
    form: str               # "bash, with timestamps", "zsh, extended", "fish", "one line per command"


def split(data: bytes) -> Split:
    """The file's commands, in order, covering every byte of it."""
    lines = data.splitlines(keepends=True)
    offsets, at = [], 0
    for line in lines:
        offsets.append(at)
        at += len(line)
    stripped = [line.rstrip(b"\r\n") for line in lines]

    def grouped(starts_here) -> list[Command]:
        out: list[Command] = []
        for i, line in enumerate(stripped):
            if starts_here(i, line) or not out:
                out.append(Command(offsets[i], offsets[i] + len(lines[i]), None))
            else:
                out[-1].end = offsets[i] + len(lines[i])
        return out

    if stripped and stripped[0].startswith(b"- cmd: "):
        commands = grouped(lambda i, line: line.startswith(b"- cmd: "))
        for c in commands:
            m = _FISH_WHEN.search(data[c.start:c.end])
            c.when = int(m[1]) if m else None
        return Split(commands, True, "fish")
    if any(_BASH_STAMP.fullmatch(line) for line in stripped):
        commands = grouped(lambda i, line: bool(_BASH_STAMP.fullmatch(line)))
        for c in commands:
            m = _BASH_STAMP.match(data[c.start:c.end])
            c.when = int(m[1]) if m else None
        return Split(commands, True, "bash, with timestamps")
    if any(_ZSH_EXTENDED.match(line) for line in stripped):
        commands = grouped(lambda i, line: bool(_ZSH_EXTENDED.match(line)))
        for c in commands:
            m = _ZSH_EXTENDED.match(data[c.start:c.end])
            c.when = int(m[1]) if m else None
        return Split(commands, True, "zsh, extended")
    # One line per command; a line ending in a backslash continues on the next.
    commands = grouped(lambda i, line: i == 0 or not stripped[i - 1].endswith(b"\\"))
    return Split(commands, False, "one line per command")


def text(data: bytes, command: Command) -> bytes:
    """The command itself: without bash's timestamp line, zsh's ": <time>:<d>;"
    prefix, or fish's "- cmd: " and "  when:" lines."""
    raw = data[command.start:command.end]
    first, _, rest = raw.partition(b"\n")
    if _BASH_STAMP.fullmatch(first.rstrip(b"\r")):
        raw = rest
    elif m := _ZSH_EXTENDED.match(raw):
        raw = raw[m.end():]
    elif raw.startswith(b"- cmd: "):
        raw = b"\n".join(line for line in raw[len(b"- cmd: "):].split(b"\n")
                         if not line.startswith((b"  when: ", b"  paths:", b"    - ")))
    return raw.rstrip(b"\r\n")


# ----------------------------------------------------------------------
# Read in pieces
# ----------------------------------------------------------------------
# A file is taken as a history by its name alone, so it can be any size.
# commands_at() finds the same commands split() would, reading the file
# through a descriptor a piece at a time and keeping no more of a line than
# its first bytes: memory grows with how many commands are asked about,
# never with the file.

_PREFIX = 256           # enough of a line to tell whether a command starts there (see _zsh_starts)
_ZSH_CUT = re.compile(rb": \d{9,11}:\d+")   # a zsh line's prefix, cut off inside its duration
_ZSH_WHEN = re.compile(rb": (\d{9,11}):")
_BREAK = re.compile(rb"\r\n|\r|\n")   # bytes.splitlines()'s line breaks


@dataclass
class _Line:
    start: int
    end: int            # one past its line break, if it has one
    prefix: bytes       # its first bytes, without the line break
    length: int         # its length without the line break
    backslash: bool     # it ends with a backslash (before the line break)


def _lines(fd: int, size: int, chunk: int):
    """Each line of the file, as split() would split it, from pieces of
    `chunk` bytes. Raises OSError if the file is shorter than `size`."""
    start, prefix, length, last = 0, bytearray(), 0, b""
    pending_cr = False   # a \r ended the last piece: it may be half of a \r\n
    pos = 0

    def line(end: int) -> _Line:
        return _Line(start, end, bytes(prefix), length, last == b"\\")

    while pos < size:
        buf = os.pread(fd, min(chunk, size - pos), pos)
        if not buf:
            raise OSError("the file got shorter while it was read")
        i = 0
        if pending_cr:
            pending_cr = False
            end = pos + 1 if buf[:1] == b"\n" else pos
            yield line(end)
            start, prefix, length, last = end, bytearray(), 0, b""
            i = end - pos
        while i < len(buf):
            m = _BREAK.search(buf, i)
            content = buf[i:m.start() if m else len(buf)]
            if content:
                if len(prefix) < _PREFIX:
                    prefix += content[:_PREFIX - len(prefix)]
                length += len(content)
                last = content[-1:]
            if m is None:
                break
            if m.group() == b"\r" and m.end() == len(buf) and pos + len(buf) < size:
                pending_cr = True
                break
            yield line(pos + m.end())
            start, prefix, length, last = pos + m.end(), bytearray(), 0, b""
            i = m.end()
        pos += len(buf)
    if pending_cr:
        yield line(size)
        start, prefix, length, last = size, bytearray(), 0, b""
    if start < size:
        yield line(size)


@dataclass
class Found:
    form: str
    exact: bool
    commands: dict[int, Command]   # {offset asked about: the command it's in}


def commands_at(fd: int, size: int, offsets, chunk: int = 1 << 20) -> Found:
    """The same as containing(split(data), offset) for each offset, read
    through `fd` in pieces. An offset in no command is left out."""
    fish = bash = zsh = False
    for n, ln in enumerate(_lines(fd, size, chunk)):
        if n == 0:
            fish = ln.prefix.startswith(b"- cmd: ")
        if ln.length <= _PREFIX and _BASH_STAMP.fullmatch(ln.prefix):
            bash = True
        if _zsh_starts(fd, ln, chunk):
            zsh = True
    if fish:
        form, exact = "fish", True
        starts = lambda ln, prev: ln.prefix.startswith(b"- cmd: ")   # noqa: E731
    elif bash:
        form, exact = "bash, with timestamps", True
        starts = lambda ln, prev: ln.length <= _PREFIX and bool(_BASH_STAMP.fullmatch(ln.prefix))  # noqa: E731
    elif zsh:
        form, exact = "zsh, extended", True
        starts = lambda ln, prev: _zsh_starts(fd, ln, chunk)   # noqa: E731
    else:
        form, exact = "one line per command", False
        starts = lambda ln, prev: prev is None or not prev.backslash   # noqa: E731

    wanted = sorted(set(o for o in offsets if 0 <= o < size))
    # (start, end, first line's prefix, whether that line is a zsh one) of each command asked about
    spans: list[tuple[int, int, bytes, bool]] = []
    k, current, prev = 0, None, None

    def close(end: int) -> None:
        nonlocal k
        c_start, c_prefix, c_zsh = current
        if k < len(wanted) and wanted[k] < end:
            spans.append((c_start, end, c_prefix, c_zsh))
            while k < len(wanted) and wanted[k] < end:
                k += 1

    for ln in _lines(fd, size, chunk):
        if current is None or starts(ln, prev):
            if current is not None:
                close(ln.start)
            # The first command starts at the first line whatever it is: whether
            # that line is a zsh one decides its time (_when).
            current = (ln.start, ln.prefix, form == "zsh, extended" and _zsh_starts(fd, ln, chunk))
        prev = ln
    if current is not None:
        close(size)

    found: dict[int, Command] = {}
    j = 0
    for c_start, c_end, c_prefix, c_zsh in spans:
        command = Command(c_start, c_end, _when(fd, form, c_start, c_end, c_prefix, chunk, c_zsh))
        while j < len(wanted) and wanted[j] < c_end:
            if wanted[j] >= c_start:
                found[wanted[j]] = command
            j += 1
    return Found(form, exact, found)


def _zsh_starts(fd: int, ln: _Line, chunk: int) -> bool:
    """_ZSH_EXTENDED.match() on the whole line, as split() does, though
    only its first bytes are kept: if they end inside the duration's
    digits, the rest of the line is read on to the first byte that isn't
    one, which has to be the ";"."""
    if _ZSH_EXTENDED.match(ln.prefix):
        return True
    if ln.length <= len(ln.prefix) or not _ZSH_CUT.fullmatch(ln.prefix):
        return False
    pos, end = ln.start + len(ln.prefix), ln.start + ln.length
    while pos < end:
        piece = os.pread(fd, min(chunk, end - pos), pos)
        if not piece:
            raise OSError("the file got shorter while it was read")
        rest = piece.lstrip(b"0123456789")
        if rest:
            return rest[:1] == b";"
        pos += len(piece)
    return False   # digits to the end of the line: no ";"


def _when(fd: int, form: str, start: int, end: int, prefix: bytes, chunk: int, zsh: bool = False) -> int | None:
    """What split() sets as the command's time, read in pieces."""
    if form == "bash, with timestamps":
        m = _BASH_STAMP.match(prefix)
    elif form == "zsh, extended":
        m = _ZSH_WHEN.match(prefix) if zsh else None   # only a line _zsh_starts() matched has a time
    elif form == "fish":
        # Searched across pieces: what's kept from one piece is enough for a
        # match that starts in it, and a match that reaches a piece's end
        # waits for the next (its time may have more digits there).
        keep, pos, tail = len(b"  when: ") + 11, start, b""
        while pos < end:
            piece = os.pread(fd, min(chunk, end - pos), pos)
            if not piece:
                raise OSError("the file got shorter while it was read")
            pos += len(piece)
            buf = tail + piece
            m = _FISH_WHEN.search(buf)
            if m and (m.end() < len(buf) or pos >= end):
                return int(m[1])
            tail = buf[m.start():] if m else buf[-keep:]
        return None
    else:
        return None
    return int(m[1]) if m else None


def containing(split_: Split, offset: int) -> Command | None:
    for c in split_.commands:
        if c.start <= offset < c.end:
            return c
    return None

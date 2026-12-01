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


def containing(split_: Split, offset: int) -> Command | None:
    for c in split_.commands:
        if c.start <= offset < c.end:
            return c
    return None

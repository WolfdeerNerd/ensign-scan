"""Ensign's logo, for the greeting at the start of a run.

ENSIGN in solid blocks with a box-line drop shadow, in the style of old
ANSI-art banners, on hand-made letters (the same drawing as
assets/ensign-logo.txt and the README's SVGs). The letters print in a
sunset gradient, purple to pink to orange, running at 45 degrees from the
top-left corner to the bottom-right (the same as the README's SVGs), with
the shadow in a lavender grey. A gradient needs exact colors, so it's used
only where the terminal has them (truecolor, or 256 colors, which Rich
rounds the gradient to). With only the basic 16 colors, the letters print
in the terminal's own cyan and the shadow in its grey, as before.

It's printed only where it will look right: on a terminal (not into a
pipe or a log), at least WIDTH + 1 columns wide, with an encoding that has
the block and box characters, and not on the kernel's bare text console
(TERM=linux), whose fonts often lack the box characters. Anywhere else the
greeting is plain text, as before. Rich leaves the colors out when NO_COLOR is set.

It sits centred over the greeting's dashed line (RULE_WIDTH characters), a
fixed CENTRED_INDENT spaces in, so it stays put however wide the window is.
The greeting's text below stays at the left. In a window too narrow for
that (under CENTRED_INDENT + WIDTH columns), it falls back to the
greeting's one-space indent.
"""
from __future__ import annotations

import math
import os

from rich.console import Console
from rich.text import Text

LINES = (
    "██████╗ ███╗  ██╗ ██████╗ ██╗ ██████╗ ███╗  ██╗",
    "██╔═══╝ ████╗ ██║ ██╔═══╝ ██║ ██╔═══╝ ████╗ ██║",
    "█████╗  ██╔██╗██║ ██████╗ ██║ ██║███╗ ██╔██╗██║",
    "██╔══╝  ██║╚████║ ╚═══██║ ██║ ██║╚██║ ██║╚████║",
    "██████╗ ██║ ╚███║ ██████║ ██║ ██████║ ██║ ╚███║",
    "╚═════╝ ╚═╝  ╚══╝ ╚═════╝ ╚═╝ ╚═════╝ ╚═╝  ╚══╝",
)
WIDTH = max(map(len, LINES))

# The greeting's dashed line, which the logo is centred over: 71 - 47
# leaves 24, so 12 spaces on each side, exactly centred.
RULE_WIDTH = 71
CENTRED_INDENT = (RULE_WIDTH - WIDTH) // 2

# The gradient: purple, pink, orange, at 45 degrees (down and to the right).
STOPS = ((0xB9, 0x67, 0xFF), (0xFF, 0x71, 0xCE), (0xFF, 0x9E, 0x4A))
ANGLE = 45
GRADIENT_SHADOW_STYLE = "#8b7fa8"   # lavender grey
GRADIENT_SYSTEMS = ("truecolor", "256")   # Rich's names for terminals with exact colors
# A terminal cell is about twice as tall as it's wide; the SVGs draw each
# cell 10 by 20, so the angle comes out the same in both.
CELL_W, CELL_H = 10, 20

# With only the 16 basic colors: the terminal's own shades.
LETTER_STYLE = "cyan"
SHADOW_STYLE = "bright_black"   # the terminal's grey


def banner(console: Console) -> list[Text] | None:
    """The logo as styled lines for `console`, or None where it wouldn't
    render properly (see the module docstring)."""
    if not console.is_terminal or console.width <= WIDTH:
        return None
    # The kernel's bare text console (Ctrl+Alt+F3): its fonts often lack
    # box-drawing characters, so the shadow would come out as ? or diamonds.
    if os.environ.get("TERM") == "linux":
        return None
    try:
        "".join(LINES).encode(console.encoding)
    except (UnicodeEncodeError, LookupError):
        return None
    gradient = console.color_system in GRADIENT_SYSTEMS
    shadow = GRADIENT_SHADOW_STYLE if gradient else SHADOW_STYLE
    # Centred over the dashed line where the window has room, else the
    # greeting's one-space indent.
    indent = CENTRED_INDENT if console.width >= CENTRED_INDENT + WIDTH else 1
    lines = []
    for y, row in enumerate(LINES):
        text = Text(" " * indent)
        x = 0
        for run in _runs(row):   # one span per run of the same kind: fewer escape codes
            if run[0] == "█" and gradient:
                for i in range(len(run)):   # each block its own color
                    text.append("█", style=_colour(x + i, y))
            else:
                text.append(run, style=LETTER_STYLE if run[0] == "█" else None if run[0] == " " else shadow)
            x += len(run)
        lines.append(text)
    return lines


def _along(x: int, y: int) -> float:
    """How far the centre of cell (x, y) is along the gradient's direction."""
    a = math.radians(ANGLE)
    return (x * CELL_W + CELL_W / 2) * math.cos(a) + (y * CELL_H + CELL_H / 2) * math.sin(a)


# The gradient runs from the first cell to the last along its direction,
# so its ends land on the drawing's corners.
_FIRST = _along(0, 0)
_LAST = _along(WIDTH - 1, len(LINES) - 1)


def _colour(x: int, y: int) -> str:
    """The gradient's color for cell (x, y), as #rrggbb."""
    t = (_along(x, y) - _FIRST) / (_LAST - _FIRST) * (len(STOPS) - 1)
    i = min(int(t), len(STOPS) - 2)
    f = t - i
    a, b = STOPS[i], STOPS[i + 1]
    return "#%02x%02x%02x" % tuple(round(a[k] + (b[k] - a[k]) * f) for k in range(3))


def _runs(row: str) -> list[str]:
    """`row` split into runs of blocks, box lines and spaces."""
    kind = lambda ch: "█" if ch == "█" else " " if ch == " " else "box"  # noqa: E731
    runs: list[str] = []
    for ch in row:
        if runs and kind(runs[-1][0]) == kind(ch):
            runs[-1] += ch
        else:
            runs.append(ch)
    return runs

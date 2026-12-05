"""The logo in the greeting: shown on a wide enough UTF-8 terminal, left out
everywhere else (a pipe or log, a narrow window, an encoding without block
characters), and the same drawing as assets/ensign-logo.txt.

    python3 tests/logo_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import io  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

from rich.console import Console  # noqa: E402

from ensign_scan import logo  # noqa: E402


# A known terminal type, whatever runs this test (only TERM=linux is skipped,
# checked below).
os.environ["TERM"] = "xterm-256color"


def console(width=80, terminal=True, encoding="utf-8", colors="standard"):
    out = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
    return Console(file=out, force_terminal=terminal, width=width, color_system=colors)


# The same drawing everywhere.
assert (ROOT / "assets" / "ensign-logo.txt").read_text(encoding="utf-8") == "\n".join(logo.LINES) + "\n"
assert set("".join(logo.LINES)) <= set("█╗╝╔╚═║ "), "blocks, box lines and spaces only"
assert logo.WIDTH == 47
assert (logo.RULE_WIDTH - logo.WIDTH) % 2 == 0, "the logo can sit exactly centred over the dashed line"
assert logo.CENTRED_INDENT * 2 + logo.WIDTH == logo.RULE_WIDTH

# Shown: a wide UTF-8 terminal. With only the 16 basic colors, letters cyan
# and the shadow grey (the terminal's own shades).
lines = logo.banner(console())
assert lines is not None and len(lines) == len(logo.LINES)
assert [line.plain for line in lines] == [" " * logo.CENTRED_INDENT + row for row in logo.LINES], "centred"
styles = {str(span.style) for line in lines for span in line.spans}
assert styles == {logo.LETTER_STYLE, logo.SHADOW_STYLE}, styles
# Centred from CENTRED_INDENT + WIDTH columns (59); narrower, down to 48,
# the one-space indent; narrower still, left out (below).
for width, indent in ((logo.CENTRED_INDENT + logo.WIDTH, logo.CENTRED_INDENT),
                      (logo.CENTRED_INDENT + logo.WIDTH - 1, 1),
                      (logo.WIDTH + 1, 1)):
    lines = logo.banner(console(width=width))
    assert lines is not None, width
    assert [line.plain for line in lines] == [" " * indent + row for row in logo.LINES], (width, indent)

# With exact colors (truecolor or 256): the sunset gradient. Every block has
# its own color, from the first stop at the top-left corner to the last at
# the bottom-right, and the shadow is the lavender grey.
hexcolor = re.compile(r"#[0-9a-f]{6}")
first, last = ("#%02x%02x%02x" % stop for stop in (logo.STOPS[0], logo.STOPS[-1]))
for colors in ("truecolor", "256"):
    lines = logo.banner(console(colors=colors))
    assert lines is not None and len(lines) == len(logo.LINES)
    assert [line.plain for line in lines] == [" " * logo.CENTRED_INDENT + row for row in logo.LINES], "same drawing, centred"
    letters, shadows = [], set()
    for y, line in enumerate(lines):
        for span in line.spans:
            chars = line.plain[span.start:span.end]
            if set(chars) == {"█"}:
                assert len(chars) == 1, "each block its own span"
                letters.append((span.start - logo.CENTRED_INDENT, y, str(span.style)))
            else:
                shadows.add(str(span.style))
    assert len(letters) == "".join(logo.LINES).count("█"), "every block colored"
    assert all(hexcolor.fullmatch(style) for _, _, style in letters), letters[:3]
    assert shadows == {logo.GRADIENT_SHADOW_STYLE}, shadows
    assert letters[0] == (0, 0, first), letters[0]
    assert logo._colour(0, 0) == first and logo._colour(logo.WIDTH - 1, len(logo.LINES) - 1) == last
    # 45 degrees: one step right and one step down move it the same distance
    # (in the drawing's 10-by-20 cells, two steps right match one down).
    assert logo._colour(2, 0) == logo._colour(0, 1)

# Left out: everywhere it wouldn't render properly.
assert logo.banner(console(terminal=False)) is None, "a pipe or a log"
assert logo.banner(console(width=logo.WIDTH)) is None, "too narrow"
assert logo.banner(console(encoding="ascii")) is None, "no block characters"
assert logo.banner(console(encoding="latin-1")) is None, "no block characters"
os.environ["TERM"] = "linux"
assert logo.banner(console()) is None, "the bare text console: its fonts often lack box characters"
os.environ["TERM"] = "tmux-256color"
assert logo.banner(console()) is not None, "only TERM=linux is skipped"
os.environ["TERM"] = "xterm-256color"

# The greeting prints it above the usual lines, and leaves it out in a pipe.
from ensign_scan import cli  # noqa: E402
from ensign_scan.config import Config  # noqa: E402

for terminal in (True, False):
    con = console(terminal=terminal)
    saved = cli.get_console
    cli.get_console = lambda con=con: con
    real_print = cli.print
    cli.print = con.print
    try:
        cli.greet(Config())
    finally:
        cli.get_console, cli.print = saved, real_print
    con.file.flush()
    text = re.sub(r"\x1b\[[0-9;]*m", "", con.file.buffer.getvalue().decode())   # colors off
    assert "Greetings," in text
    assert re.search(r"^-{%d}$" % logo.RULE_WIDTH, text, re.M), "the dashed line is RULE_WIDTH long"
    assert "\n Greetings," in text, "the greeting's text stays at the left"
    assert ("██████╗" in text) == terminal, (terminal, text[:200])
    # Three blank lines above the logo; the plain greeting keeps its one.
    assert text.startswith("\n\n\n" if terminal else "\n Greetings,"), (terminal, text[:200])
    if terminal:
        assert text[3:].lstrip(" ").startswith("██████╗"), text[:200]

print("logo test passed ✓")

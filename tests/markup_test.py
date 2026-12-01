"""Text that can come from outside Ensign never reaches rich unescaped.

rich reads "[...]" in printed text as markup. File names, error messages
(Python puts the path into an OSError's text), package and game names can
all hold it, and "[/b]" stops the command with a MarkupError while
"[black on black]" hides the rest of its line. fsutil.shown() escapes it.

This check reads Ensign's source: in every module that prints through
rich, an f-string interpolating one of the names below, which by
convention hold such text, must pass it through shown(). It can't see
every case; it keeps the known ones from coming back.

Run: python3 tests/markup_test.py
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Names that, across Ensign, hold an exception or a message built from one.
RISKY = {"exc", "err", "e", "error", "why", "how", "caution", "refused", "refusal"}

bad = []
for f in sorted((ROOT / "ensign_scan").rglob("*.py")):
    src = f.read_text()
    if "from rich import print" not in src and "print_unwrapped" not in src:
        continue   # plain print: no markup is read
    for node in ast.walk(ast.parse(src)):
        if not (isinstance(node, ast.Call)
                and getattr(node.func, "id", getattr(node.func, "attr", None)) in ("print", "print_unwrapped")):
            continue
        if any(k.arg == "file" for k in node.keywords):
            continue   # to stderr through the builtin print
        for sub in ast.walk(node):
            if isinstance(sub, ast.FormattedValue) and isinstance(sub.value, ast.Name) \
                    and sub.value.id in RISKY:
                bad.append(f"{f.relative_to(ROOT)}:{sub.value.lineno}: {{{sub.value.id}}}")
assert not bad, "printed through rich without shown():\n  " + "\n  ".join(bad)
print("markup escaping test passed ✓")
print("\nAll markup tests passed ✓")

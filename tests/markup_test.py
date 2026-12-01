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
# Names that, across Ensign, hold an exception or a message built from one,
# or a value read back from Ensign's database (a status, a hash), which
# anything running as you can write.
RISKY = {"exc", "err", "e", "error", "why", "how", "caution", "refused", "refusal", "status", "digest"}
# Calls that build a command to paste, which holds this run's --config path:
# a folder named "my [configs]" lost "[configs]" on screen, so the pasted
# command named another file.
COMMANDS = {"prefix", "_cmd", "_read", "_hint", "config_part", "_acknowledge_command"}


def _risky(expr) -> str | None:
    if isinstance(expr, ast.Name) and expr.id in RISKY:
        return expr.id
    if isinstance(expr, ast.Call):
        func = expr.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name in COMMANDS:
            return f"{name}()"
        # prefix().removeprefix(...) and the like
        if isinstance(func, ast.Attribute):
            return _risky(func.value)
    return None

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
            if isinstance(sub, ast.FormattedValue):
                found = _risky(sub.value)
                if found:
                    bad.append(f"{f.relative_to(ROOT)}:{sub.value.lineno}: {{{found}}}")
assert not bad, "printed through rich without shown():\n  " + "\n  ".join(bad)
print("markup escaping test passed ✓")

# --- and at run time: a --config path with brackets is printed as it is -----------------------
import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402

sys.path.insert(0, str(ROOT))
from ensign_scan import allowlist, commands  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402

with tempfile.TemporaryDirectory() as d:
    engine = make_engine(f"sqlite:///{d}/system.db")
    for config_path in ("/home/USER/my [configs]/ensign.toml", "/home/USER/a[/b]c.toml"):
        commands._CONFIG = config_path
        with contextlib.redirect_stdout(io.StringIO()) as out:
            allowlist.list_allowed(engine)
        flat = " ".join(out.getvalue().split())   # rich wraps long lines
        assert config_path in flat, flat
    commands._CONFIG = None
print("config path in a pasted command test passed ✓")
print("\nAll markup tests passed ✓")

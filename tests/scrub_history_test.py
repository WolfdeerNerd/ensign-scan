"""tools/scrub-history: removing whole commands from a shell's history.

Checked here:

  * a dry run changes nothing and prints no credential;
  * --apply removes whole commands (multi-line ones, and their timestamp
    lines) that hold a credential or the text named, and nothing else, in
    bash (with and without timestamps), zsh and fish history; the new file
    is the user's alone;
  * with Ensign importable it finds what Ensign's own check finds (a
    password written out), and without it, still the token formats;
  * the infected list points to it for a command history file.

    python3 tests/scrub_history_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import os  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import reports  # noqa: E402

TOOL = ROOT / "tools" / "scrub-history"
TOKEN = "ghp_" + "A1b2C3d4" * 5


def run(path: Path, *args: str, ensign: bool = True) -> str:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    if ensign:
        env["PYTHONPATH"] = str(ROOT)
    # -I would ignore PYTHONPATH; -S keeps an installed Ensign out of the "without" run.
    cmd = [sys.executable, *([] if ensign else ["-S"]), str(TOOL), "--file", str(path), *args]
    done = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd="/", timeout=60)
    assert done.returncode == 0, done
    return done.stdout


with tempfile.TemporaryDirectory() as d:
    bash = Path(d, "bash_history")
    original = (f"#1794801758\npython check.py\n#1794829061\nfor s in 'WScript.CreateObject(\"x\")' y; do\n"
                f"  echo $s\ndone\n#1794829118\nexport GH_TOKEN={TOKEN}\n#1794829119\n"
                f"export DB_PASSWORD=Hunter2!\n#1794839047\nls\n")
    bash.write_text(original)
    out = run(bash, "WScript.CreateObject")
    assert "3 command(s) to remove" in out and "Dry run" in out, out
    assert TOKEN not in out and "Hunter2" not in out, "credentials are masked"
    assert bash.read_text() == original, "a dry run changes nothing"
    out = run(bash, "WScript.CreateObject", "--apply")
    assert bash.read_text() == "#1794801758\npython check.py\n#1794839047\nls\n", bash.read_text()
    assert (bash.stat().st_mode & 0o777) == 0o600
    assert sorted(p.name for p in Path(d).iterdir()) == ["bash_history"], "no temporary file left"

    # Without Ensign: the token formats still; a password written out isn't known then.
    bash.write_text(f"ls\nexport GH_TOKEN={TOKEN}\nexport DB_PASSWORD=Hunter2!\n")
    run(bash, "--apply", ensign=False)
    assert bash.read_text() == "ls\nexport DB_PASSWORD=Hunter2!\n", bash.read_text()

    zsh = Path(d, "zsh_history")
    zsh.write_text(f": 1700000000:0;ls\n: 1700000001:0;echo a \\\n  {TOKEN}\n: 1700000002:0;pwd\n")
    run(zsh, "--apply")
    assert zsh.read_text() == ": 1700000000:0;ls\n: 1700000002:0;pwd\n", zsh.read_text()

    fish = Path(d, "fish_history")
    fish.write_text(f"- cmd: ls\n  when: 1\n- cmd: export X={TOKEN}\n  when: 2\n- cmd: pwd\n  when: 3\n")
    run(fish, "--apply")
    assert fish.read_text() == "- cmd: ls\n  when: 1\n- cmd: pwd\n  when: 3\n", fish.read_text()

    clean = Path(d, "clean")
    clean.write_text("ls\npwd\n")
    assert "Nothing to remove" in run(clean, "--apply") and clean.read_text() == "ls\npwd\n"
print("scrub-history tool test passed ✓")

assert "tools/scrub-history" in reports.history_note("/home/USER/.bash_history")
assert reports.history_note("/home/USER/.local/share/fish/fish_history") is not None
assert reports.history_note("/home/USER/notes.txt") is None
print("history note test passed ✓")

print("\nAll scrub-history tests passed ✓")

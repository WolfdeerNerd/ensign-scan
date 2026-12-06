"""The agent-settings check (.github/scripts/check_agent_settings.py).

No file in a .claude folder, at any depth and in any letter case, may be in
the repository: a repository's agent settings folder can carry instructions
or hooks that run when someone clones it. A tracked one fails the check,
even if .gitignore lists it (a file added with `git add -f`); folders that
only look alike (claude/, .claude-notes/) pass, and so does an untracked one.

Run: python3 tests/agent_settings_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

SCRIPT = ROOT / ".github" / "scripts" / "check_agent_settings.py"
if shutil.which("git") is None:
    print("agent-settings test skipped: no git here")
    raise SystemExit(0)


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org"))


def check(files: dict[str, str], *, add: bool = True, force: bool = False) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d)
        git(repo, "init", "-q")
        (repo / ".gitignore").write_text(".claude/\n")
        for name, text in files.items():
            path = repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        if add:
            git(repo, "add", *(["-f"] if force else []), "--", *files, ".gitignore")
        return subprocess.run([sys.executable, str(SCRIPT), "--files", str(repo)],
                              capture_output=True, text=True)


for files in ({".claude/settings.json": "{}"},
              {"docs/.claude/commands/x.md": "x"},
              {".Claude/settings.json": "{}"},
              {".CLAUDE/hooks/run.sh": "x"}):
    got = check(files, force=True)
    assert got.returncode == 1, f"a tracked agent settings folder passed: {list(files)} {got.stdout}{got.stderr}"
    assert next(iter(files)) in got.stdout, got.stdout
print("tracked agent settings fail test passed ✓")

for files in ({"claude/notes.md": "x"}, {".claude-notes/a.md": "x"}, {"a/.claudex/b": "x"},
              {"README.md": "mentions .claude/ in text"}):
    got = check(files)
    assert got.returncode == 0, f"{list(files)} failed: {got.stdout}{got.stderr}"
got = check({".claude/settings.json": "{}"}, add=False)
assert got.returncode == 0, f"an untracked, ignored folder failed: {got.stdout}"
print("look-alikes and untracked pass test passed ✓")

got = subprocess.run([sys.executable, str(SCRIPT), "--files", str(ROOT)], capture_output=True, text=True)
assert got.returncode == 0, f"this repository holds one: {got.stdout}{got.stderr}"
print("this repository test passed ✓")

print("\nAll agent-settings tests passed ✓")

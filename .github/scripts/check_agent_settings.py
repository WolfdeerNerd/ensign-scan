"""Fail if any file in a .claude folder is in the repository, at any depth
and in any letter case.

A repository's AI agent settings folder can carry instructions or hooks
that an agent runs when someone clones the repository and opens it. This
repository keeps none. .gitignore stops an accidental commit; this check
also stops one added on purpose (git add -f), in a pull request or a push.

    python3 .github/scripts/check_agent_settings.py --files [DIR]
        Every file git tracks under DIR (default: the current directory).
        Runs in the "lint" job of .github/workflows/tests.yml.

The paths found are printed: they're the repository's own file names.
"""
from __future__ import annotations

import subprocess
import sys

FOLDER = ".claude"


def tracked(folder: str) -> list[str]:
    done = subprocess.run(["git", "-C", folder, "ls-files", "-z"], capture_output=True, check=True)
    return [name for name in done.stdout.decode("utf-8", "surrogateescape").split("\0") if name]


def found(names: list[str]) -> list[str]:
    return [name for name in names
            if any(part.casefold() == FOLDER for part in name.split("/")[:-1])]


def main(argv: list[str]) -> int:
    if not argv or argv[0] != "--files" or len(argv) > 2:
        print(__doc__)
        return 2
    try:
        names = tracked(argv[1] if len(argv) == 2 else ".")
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Couldn't list the repository's files: {exc}")
        return 2
    bad = found(names)
    if bad:
        print(f"{len(bad)} file(s) in a {FOLDER} folder, which this repository doesn't keep "
              f"(agent settings can run instructions or hooks on a clone). Remove them:")
        for name in bad:
            print(f"  {name.encode('ascii', 'backslashreplace').decode()}")
        return 1
    print(f"No {FOLDER} folder in this repository's files.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""Swap a pull request description's claude.ai/code link for
claude.com/claude-code, then check that no claude.ai link is left.

Some tools that open pull requests rewrite the "Generated with Claude Code"
footer to point at claude.ai/code. This repository keeps claude.ai links out
of everything it publishes (a conversation link is caught by the "No
conversation links" check; this one catches the rest). The workflow
.github/workflows/pr-footer.yml runs this on every pull request and again
whenever its description is edited.

Only the bare product link is swapped: https://claude.ai/code, with nothing
after "code" but punctuation or the end of the link. Anything longer
(claude.ai/code/session_..., or any other claude.ai page) is left as it is
and fails the check, for a person to remove: guessing at what to cut out of
someone's text could hide what was there.

Two steps, each reading a file the workflow fetched with `gh api`:

  fix PR_JSON PAYLOAD_JSON
      Writes {"body": ...} to PAYLOAD_JSON, for `gh api -X PATCH --input`,
      only when the description needs the swap. Exit 0 either way.
  check PR_JSON
      Fails (exit 1) if the description still holds any claude.ai link:
      the swap couldn't be made (a pull request from a fork gets a
      read-only token) or didn't stick, or a link it doesn't swap is there.

Like the other checks, it reads the description from a file, never from an
environment variable, and prints only WHERE a link is, never the link: the
logs of a public repository's Actions runs are public.
"""
from __future__ import annotations

import json
import re
import sys

PRODUCT = "https://claude.com/claude-code"

# The bare product link, with or without "www." or the scheme's "s".
SWAP = re.compile(r"https?://(?:www\.)?claude\.ai/code(?![\w/-]|\.\w)", re.IGNORECASE)

# Any clickable claude.ai link: GitHub makes a link of http(s):// and www.
# addresses, with or without markdown around them.
ANY = re.compile(r"(?:https?://|\bwww\.)(?:[\w-]+\.)*claude\.ai\b", re.IGNORECASE)


def swapped(body: str | None) -> str | None:
    """The description with the product link swapped, or None if there's
    nothing to swap."""
    if not body:
        return None
    new = SWAP.sub(PRODUCT, body)
    return new if new != body else None


def lines_with_links(body: str | None) -> list[int]:
    """1-based numbers of the lines holding a claude.ai link."""
    if not body:
        return []
    return sorted({body.count("\n", 0, m.start()) + 1 for m in ANY.finditer(body)})


def _body(path: str) -> str | None:
    with open(path, encoding="utf-8") as f:
        body = json.load(f).get("body")
    if body is not None and not isinstance(body, str):
        raise SystemExit("the pull request's description isn't text")
    return body


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "fix":
        new = swapped(_body(argv[2]))
        if new is None:
            print("Nothing to swap.")
            return 0
        with open(argv[3], "w", encoding="utf-8") as f:
            json.dump({"body": new}, f)
        print(f"Swapping the footer link for {PRODUCT}.")
        return 0
    if len(argv) == 3 and argv[1] == "check":
        lines = lines_with_links(_body(argv[2]))
        if not lines:
            print("No claude.ai links in the description.")
            return 0
        where = ", ".join(map(str, lines))
        print(f"::error::claude.ai link in the PR description, line {where}")
        print("The description still links to claude.ai. Either the swap couldn't be made (a pull "
              "request from a fork can't be edited by this check) or the link isn't the bare "
              f"product link. Replace it with {PRODUCT} or remove it, on GitHub: this check runs "
              "again by itself.")
        return 1
    print("usage: fix_footer_link.py fix PR_JSON PAYLOAD_JSON | check PR_JSON", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

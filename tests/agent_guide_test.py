"""docs/Agent_Guide.md keeps up with Ensign.

An agent follows the guide literally, so a command or a JSON field it
doesn't mention is one the agent won't know how to treat. This fails when
a command is added without a row in the guide's table, or triage gains a
JSON field the guide doesn't describe.

    python3 tests/agent_guide_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import dataclasses  # noqa: E402
import re  # noqa: E402

from ensign_scan import commands, personal, sigmatch, triage  # noqa: E402

guide = (ROOT / "docs" / "Agent_Guide.md").read_text(encoding="utf-8")
table = guide[guide.index("## Which commands are safe to run"):guide.index("### The run lock")]

# --- every command has a row ------------------------------------------------------------------
# A row's first cell can name several commands: "`allow`, `unallow`, ..." or "`list infected [PATH ...]`".
named = {re.match(r"[a-z][a-z-]*", name)[0]
         for line in table.splitlines() if line.startswith("| `")
         for name in re.findall(r"`([^`]+)`", line.split("|")[1])}
missing = [c.name for c in commands.COMMANDS if c.name not in named]
assert not missing, f"commands with no row in the guide's table: {missing}"
print("commands test passed ✓")

# --- every JSON field triage can emit is described -------------------------------------------
fields: set[str] = set()
for cls in (triage.Result, triage.Coverage, triage.Detection, triage.Recheck, triage.Origin,
            sigmatch.Signature, sigmatch.Part, sigmatch.Match, personal.Result, personal.Found):
    fields |= {f.name for f in dataclasses.fields(cls)}
fields -= {"verdict", "reasons", "raw"}            # verdict/reasons move under "assessment"; raw is never emitted
fields |= {"schema", "assessment", "error"}
described = guide[guide.index("### Fields"):guide.index("### Coverage")]
missing = sorted(f for f in fields if f"`{f}`" not in described and f"`{f}" not in described
                 and f".{f}`" not in described and f".{f}" not in described)
assert not missing, f"triage JSON fields the guide doesn't describe: {missing}"
assert f'"schema": "{triage.SCHEMA}"' in guide, "the guide names the current schema"
print("JSON fields test passed ✓")

# --- every verdict and coverage level is explained -----------------------------------------
for value in (triage.NOTHING_FOUND, triage.LIKELY_FALSE_POSITIVE, triage.INVESTIGATE, triage.TREAT_AS_REAL,
              triage.INCOMPLETE, triage.UNKNOWN, triage.SCANNED, triage.SWEPT, triage.NOT_FULLY_SCANNED,
              triage.NOT_SCANNED):
    assert f"`{value}`" in guide, f"{value} isn't explained in the guide"
print("verdicts test passed ✓")

# --- --read-only: the guide lists exactly what the code allows ------------------------------
from ensign_scan import cli  # noqa: E402
section = guide[guide.index("### `--read-only`"):guide.index("### The run lock")]
for name in cli.READ_ONLY_COMMANDS:
    assert f"`{name}`" in section, f"--read-only allows {name}, but the guide doesn't say so"
print("read-only test passed ✓")

print("\nAll agent guide tests passed ✓")

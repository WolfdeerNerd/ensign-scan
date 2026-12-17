"""yara-x runs within a memory allowance, and reaching it is said.

yara-x keeps up to MATCH_CAP matches for every pattern, and a file that
matches many patterns everywhere (zeros, against patterns of zeros) fills
that for each of them. Checked here, with made-up rules and a made-up file
of zeros:

  * the sweep's YARA child: past its allowance, the pass fails with the
    allowance as the reason, never as "nothing found" and never as the
    sandbox stopping it; within an ordinary one, the same file is scanned;
  * triage's signature search: the same, as "The search didn't finish";
  * a child given no allowance refuses to scan;
  * the setting: 25 by default, clamped to its range with a warning.

    python3 tests/yara_memory_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import inspect  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import config as config_mod, memgroup, sandbox, yaraengine, yarachild  # noqa: E402

ENGINE = yaraengine.find()
if ENGINE is None:
    print("yara-x isn't installed: every yara_memory test skipped (nothing here can be checked)")
    raise SystemExit(0)

assert "memory" in inspect.signature(yarachild.Worker).parameters, \
    "the sweep's YARA child has no memory allowance: yara-x can take as much memory as a file makes it"

MiB = 2**20
SMALL = 256 * MiB    # far below what FLOODS patterns filled to the cap take (about 90 MiB each)
ORDINARY = 4096 * MiB
FLOODS = 10


def flooding_rules() -> str:
    """FLOODS rules whose patterns match a file of zeros at every byte, each
    tied to a range of offsets, as the sweep's translated signatures are."""
    return "\n".join(
        f'rule Flood{i} {{ meta: clamav_name = "Test.Flood-{i}" '
        f"strings: $a = {{ 00 ?? 00 [{i + 1}] 00 }} condition: $a in ({5000 + i}..{6000 + i}) }}"
        for i in range(FLOODS))


with tempfile.TemporaryDirectory() as d:
    zeros = Path(d, "zeros.bin")
    with open(zeros, "wb") as f:
        f.truncate(32 * MiB)          # 32 million places to match: past the cap for every pattern
    compiled = {"any": ENGINE.compile(flooding_rules())}
    names = {"any": frozenset(f"Test.Flood-{i}" for i in range(FLOODS))}

    # --- the sweep's YARA child -------------------------------------------------------------------
    if yarachild.why_not_possible():
        print(f"sweep's YARA child: skipped ({yarachild.why_not_possible()})")
    else:
        fd = os.open(zeros, os.O_RDONLY)
        try:
            small = yarachild.Worker(compiled, names, memory=SMALL)
            try:
                hits = small.scan(fd, ["any"], "a file of zeros")
                raise AssertionError(f"past its allowance, the YARA pass answered as if it finished: {hits}")
            except yarachild.ChildFailed as exc:
                said = str(exc)
            assert "memory allowance" in said and "256 MiB" in said, said
            assert "sandbox stopped" not in said, f"reaching the allowance read as a sandbox stop: {said}"
            ordinary = yarachild.Worker(compiled, names, memory=ORDINARY)
            hits = ordinary.scan(fd, ["any"], "a file of zeros")
            assert sorted(n for n, _ in hits) == sorted(names["any"]), hits
        finally:
            os.close(fd)
        print("sweep YARA allowance test passed ✓")

        # A child given no allowance refuses to scan: it never runs without one.
        payload = io.BytesIO()
        compiled["any"].serialize_into(payload)
        for header in ({"buckets": {"any": len(payload.getvalue())}},
                       {"buckets": {"any": len(payload.getvalue())}, "memory": "lots"},
                       {"buckets": {"any": len(payload.getvalue())}, "memory": 0}):
            fd = os.open(zeros, os.O_RDONLY)
            try:
                argv = yarachild.Worker(compiled, names, memory=ORDINARY)._child_argv(fd, None)
                done = subprocess.run(argv, pass_fds=[fd], capture_output=True,
                                      input=json.dumps(header).encode() + b"\n" + payload.getvalue())
            finally:
                os.close(fd)
            assert done.returncode == sandbox.FAILED and not done.stdout, \
                f"a child given {header.get('memory')!r} as its allowance didn't refuse: {done.returncode}"
            assert b"no memory allowance" in done.stderr, done.stderr[-200:]
        print("no allowance refused test passed ✓")

    # --- triage's signature search ----------------------------------------------------------------
    from ensign_scan import sigsearch  # noqa: E402
    if sigsearch.why_not_possible(sigsearch.FILE):
        print(f"signature search allowance: skipped ({sigsearch.why_not_possible(sigsearch.FILE)})")
    else:
        rules = {f"p{i}": ENGINE.compile(
            f"rule p{i} {{ strings: $a = {{ 00 ?? 00 [{i + 1}] 00 }} condition: $a }}") for i in range(FLOODS)}
        fd = os.open(zeros, os.O_RDONLY)
        try:
            try:
                got = sigsearch.search(rules, {}, keep=20, fd=fd, size=zeros.stat().st_size, memory=SMALL)
                raise AssertionError(f"past its allowance, the search answered as if it finished: {got}")
            except sigsearch.Failed as exc:
                said = str(exc)
            assert "memory allowance" in said and "256 MiB" in said, said
            got = sigsearch.search(rules, {}, keep=20, fd=fd, size=zeros.stat().st_size, memory=ORDINARY)
            assert all(isinstance(a, sigsearch.Searched) and a.total > 0 for a in got.values()), got
        finally:
            os.close(fd)
        print("signature search allowance test passed ✓")

# --- the setting ----------------------------------------------------------------------------------
assert config_mod.Config().yara_memory_percent == 25
for given, kept in ((1, config_mod.YARA_MEMORY_PERCENT_MIN), (99, config_mod.YARA_MEMORY_PERCENT_MAX), (40, 40)):
    out = io.StringIO()
    with redirect_stdout(out):
        got = config_mod.Config._from_dict({"yara_memory_percent": given}, source="test").yara_memory_percent
    assert got == kept, (given, got)
    assert ("yara_memory_percent" in out.getvalue()) == (given != kept), out.getvalue()
_ram = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
_group = memgroup.group_limit()   # a lower limit on this test's group counts instead (memory_group_test.py)
assert yarachild.allowance(25) == min(_ram, _group.size or _ram) * 25 // 100
print("setting test passed ✓")

print("\nAll yara_memory tests passed ✓")
sys.exit(0)

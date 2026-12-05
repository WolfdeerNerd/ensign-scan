"""The YARA child's system calls are all on its list (sandbox._YARA_CALLS).

Once the YARA child has locked itself down (sandbox.lock_down_here), the
system-call filter ends it the moment it makes a call that isn't on its
list. A yara-x or Python update can start using a new one; then every YARA
pass stops with an error (never "clean") until the list is updated. This
test finds that first, and names the call.

It does what the child does after its lockdown, under strace and without
the sandbox (strace sees the same calls): yara-x scans files by their
/proc/self/fd path (small, large, with and without a match, rules with
jumps, case-insensitive strings and a regular expression), and the answer
is written with os.write. Only the calls after a marker count: what Python
and yara-x do while starting, and while loading the rules, happens before
the lockdown.

The CI runs it on x86_64 and on ARM (both have strace and yara-x), so a new
call shows up there before it shows up on someone's machine.

Needs strace and yara-x; skipped with a note otherwise.

    python3 tests/yara_syscall_list_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import importlib.util  # noqa: E402
import os  # noqa: E402
import platform  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402

from ensign_scan import sandbox  # noqa: E402

strace = shutil.which("strace")
if not strace or importlib.util.find_spec("yara_x") is None:
    print(f"YARA system-call list test skipped: no {'strace' if not strace else 'yara-x'} here")
    raise SystemExit(0)
if sandbox.machine() is None:
    raise SystemExit(f"no system-call list for {platform.machine()}: every YARA pass here would fail")

# --- every name on the YARA list has a number on both CPUs -----------------------------------
names = getattr(sandbox, "_YARA_CALLS", ())
assert names, "no list of system calls for the YARA child"
for table in (sandbox._X86_64, sandbox._AARCH64):
    missing = [n for n in names if n not in table]
    assert not missing, f"on the YARA list but not in a CPU's table: {missing}"
assert "execve" not in names and "ioctl" not in names, "the YARA child runs nothing and needs no ioctl"
print("YARA list names test passed ✓")

# --- what the scan calls is on the list ------------------------------------------------------
CHILD = r"""
import json, os, sys, yara_x
rules = yara_x.compile(r'''
rule jumps { strings: $a = { 4E 45 45 ?? [0-16] 44 4C 45 } condition: $a }
rule anycase { strings: $a = "Plain Text" nocase condition: $a }
rule regex { strings: $a = /ab+c[0-9]{2}/ condition: $a }
''')
fds = [os.open(p, os.O_RDONLY) for p in sys.argv[1:]]
os.getppid()   # the marker: what follows is what the child does after its lockdown
for fd in fds:
    hits = [r.identifier for r in yara_x.Scanner(rules).scan_file(f"/proc/self/fd/{fd}").matching_rules]
    os.write(1, json.dumps({"hits": hits}).encode() + b"\n")
"""
CALL = re.compile(r"^(?:\d+\s+)?([a-z_0-9]+)\(")

with tempfile.TemporaryDirectory() as d:
    files = {"empty": b"", "small": b"some PLAIN text and abbbc42\n",
             "large": os.urandom(64 * 2**20) + b"NEE\x00xxDLE"}
    paths = []
    for name, data in files.items():
        path = os.path.join(d, name)
        with open(path, "wb") as f:
            f.write(data)
        paths.append(path)
    trace = os.path.join(d, "trace")
    done = subprocess.run([strace, "-f", "-qq", "-o", trace, sys.executable, "-I", "-c", CHILD, *paths],
                          capture_output=True, text=True, timeout=600)
    assert done.returncode == 0, done.stderr[-500:]
    answers = [line for line in done.stdout.splitlines() if line.startswith("{")]
    assert len(answers) == 3 and '"jumps"' in answers[2] and '"anycase"' in answers[1], answers
    after, seen = False, set()
    with open(trace) as f:
        for line in f:
            m = CALL.match(line)
            if not m:
                continue
            if m.group(1) == "getppid":
                after = True
            elif after:
                seen.add(m.group(1))
    assert after, "the marker wasn't traced"
    missing = sorted(seen - set(names))
    assert not missing, (f"the YARA scan made system calls its list doesn't allow, so the sandbox "
                         f"would end it: {missing}. Add them to sandbox._YARA_CALLS, if they're safe")
print(f"YARA system-call trace test passed ✓ ({len(seen)} calls, all on the list)")

print("\nAll YARA system-call list tests passed ✓")

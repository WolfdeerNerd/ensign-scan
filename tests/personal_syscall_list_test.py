"""The personal-information check's system calls are all on its list
(sandbox._READER_CALLS).

Once the check's child has locked itself down (sandbox.lock_down_reader),
the system-call filter ends it the moment it makes a call that isn't on its
list, and that list has no call that names a file. A Python update can
start using a new call; then every check stops with "couldn't be checked"
(never "nothing personal") until the list is updated. This test finds that
first, and names the call.

It does what the child does after its lockdown, under strace and without
the sandbox (strace sees the same calls): the real check (personal._check)
reads each file through its open descriptor, and the answer is written with
os.write. The files take every route through the check: empty, credentials
and email addresses, UTF-16 text in both byte orders, a program, a large
file read in several chunks, a file that shrank while being read and one
that grew. Only the calls after a marker count: imports, and building the
patterns (which looks you up in /etc/passwd), happen before the lockdown.

The CI runs it where it has strace: on Arch (the newest Python and C
library), on ARM and in the live job, so a new call shows up there before
it shows up on someone's machine.

Needs strace; skipped with a note otherwise.

    python3 tests/personal_syscall_list_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import os  # noqa: E402
import platform  # noqa: E402
import random  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402

from ensign_scan import sandbox  # noqa: E402

strace = shutil.which("strace")
if not strace:
    print("personal-check system-call list test skipped: no strace here")
    raise SystemExit(0)
if sandbox.machine() is None:
    raise SystemExit(f"no system-call list for {platform.machine()}: every personal check here would fail")

# --- every name on the list has a number on both CPUs ----------------------------------------
names = getattr(sandbox, "_READER_CALLS", ())
assert names, "no list of system calls for the personal check's child"
for table in (sandbox._X86_64, sandbox._AARCH64):
    missing = [n for n in names if n not in table]
    assert not missing, f"on the reader's list but not in a CPU's table: {missing}"
print("reader list names test passed ✓")

# --- what the check calls is on the list -----------------------------------------------------
# Each file: its path, and the size the check is told (smaller: it grew
# while being read; larger: it shrank).
CHILD = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from dataclasses import asdict
from ensign_scan import filekind, fsutil, personal   # every import the check makes, first
patterns = personal._patterns()                       # who you are: /etc/passwd, before the lockdown
personal._patterns = lambda: patterns
class Reader:
    def __init__(self, fd): self.fd = fd
    def read(self, n): return os.read(self.fd, n)
jobs = [(os.open(p, os.O_RDONLY), int(n)) for p, n in zip(sys.argv[2::2], sys.argv[3::2])]
os.getppid()   # the marker: what follows is what the child does after its lockdown
for fd, size in jobs:
    result = personal._check(Reader(fd), size, None)
    os.write(1, json.dumps(asdict(result)).encode() + b"\n")
"""
CALL = re.compile(r"^(?:\d+\s+)?([a-z_0-9]+)\(")

rng = random.Random(2000)
text = "".join(rng.choice("abcdefghij klmnop\n") for _ in range(200_000)).encode()
files = {
    "empty": (b"", 0),
    "plain": (b"contact alice.example@example.org\nAKIAZZZZZZZZZZZZZZZZ\npassword=Hunter2xyzQ\n", None),
    "utf16le": ("mail bob.sample@example.net now".encode("utf-16-le"), None),
    "utf16be": ("mail bob.sample@example.net now".encode("utf-16-be"), None),
    "program": (b"\x7fELF\x02\x01\x01" + b"\0" * 64 + b"carol@example.com", None),
    "large": (text * 100 + b" dave@example.org ", None),       # about 20 MB: several chunks
    "shrank": (b"erin@example.org and more", 4096),             # told 4096 bytes, has 25
    "grew": (b"frank@example.org and more", 10),                # told 10 bytes, has more
}

with tempfile.TemporaryDirectory() as d:
    args = []
    for name, (data, told) in files.items():
        path = os.path.join(d, name)
        with open(path, "wb") as f:
            f.write(data)
        args += [path, str(len(data) if told is None else told)]
    trace = os.path.join(d, "trace")
    done = subprocess.run([strace, "-f", "-qq", "-o", trace, sys.executable, "-I", "-c", CHILD,
                           str(ROOT), *args], capture_output=True, text=True, timeout=900)
    assert done.returncode == 0, done.stderr[-800:]
    answers = [line for line in done.stdout.splitlines() if line.startswith("{")]
    assert len(answers) == len(files), (len(answers), done.stdout[-500:])
    by_name = dict(zip(files, answers, strict=True))
    assert '"aws-key"' in by_name["plain"] and '"email"' in by_name["utf16be"], by_name
    assert "Only the first" in by_name["shrank"] and '"sha256": null' in by_name["grew"], by_name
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
    assert not missing, (f"the personal check made system calls its list doesn't allow, so the "
                         f"sandbox would end it: {missing}. Add them to sandbox._READER_CALLS only "
                         f"if they're safe: none may name a file")
print(f"reader system-call trace test passed ✓ ({len(seen)} calls, all on the list: {sorted(seen)})")

print("\nAll personal-check system-call list tests passed ✓")

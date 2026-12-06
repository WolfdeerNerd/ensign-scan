"""Running a sandboxed child (ensign_scan/childproc.py).

  * Interrupted while it waits (Ctrl+C), run() ends the child before it
    lets the interruption through. The children leave Ctrl+C's reach (a
    session of their own, sandbox.py), so nothing else would: one left
    behind keeps reading its file, as root under sudo, until it's done.
  * The answer is kept up to its limit, the rest drained; only the end of
    stderr is kept.

Run: python3 tests/childproc_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import signal  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

from ensign_scan import childproc  # noqa: E402

# --- interrupted: the child is ended too --------------------------------------------------
# The child leaves the process group as the sandboxed children do, so a
# Ctrl+C at the terminal would never reach it.
SLEEPER = [sys.executable, "-I", "-c", "import os, time; os.setsid(); time.sleep(60)"]
seen = {}


def started(proc) -> None:
    if proc is not None:
        seen["proc"] = proc


def interrupt(_sig, _frame):
    raise KeyboardInterrupt


old = signal.signal(signal.SIGALRM, interrupt)
signal.alarm(2)
try:
    childproc.run(SLEEPER, [], "a test child", reply_limit=100, started=started)
    raise AssertionError("run() wasn't interrupted")
except KeyboardInterrupt:
    pass
finally:
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)
proc = seen["proc"]
deadline = time.monotonic() + 5
while proc.poll() is None and time.monotonic() < deadline:
    time.sleep(0.05)
alive = proc.poll() is None
if alive:
    proc.kill()
    proc.wait()
assert not alive, "interrupted, run() left its child running (it would keep reading its file)"
print("interrupted child test passed ✓")

# --- the answer is capped, stderr keeps its end -------------------------------------------
LOUD = [sys.executable, "-I", "-c",
        "import os; os.write(1, b'a' * 300000); os.write(2, b'x' * 10000 + b'the end')"]
code, reply, tail = childproc.run(LOUD, [], "a test child", reply_limit=1000, tail_limit=100)
assert code == 0 and reply == b"a" * 1001, (code, len(reply))
assert len(tail) == 100 and tail.endswith(b"the end"), tail
print("capped answer test passed ✓")

assert childproc.stopped_by(-signal.SIGKILL) == "SIGKILL" and childproc.stopped_by(0) is None
print("\nAll childproc tests passed ✓")

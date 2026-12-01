"""longrun.Watch: work that runs long is logged, never stopped.

Run: python3 tests/longrun_test.py
"""
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ensign_scan import longrun  # noqa: E402

logged: list[str] = []
catch = logging.Handler()
catch.emit = lambda record: logged.append(record.getMessage())
logging.getLogger("ensign_scan.longrun").addHandler(catch)

# Quick work: nothing logged.
with longrun.Watch("quick work", every=5):
    pass
assert logged == [], logged

# Slow work: still running while it goes, and its total when it ends; never cut short.
done = []
with longrun.Watch("slow work", every=0.2):
    time.sleep(0.7)
    done.append(True)
assert done, "the work runs to the end"
assert sum(m.startswith("still running: slow work, after ") for m in logged) >= 2, logged
assert logged[-1].startswith("ran long: slow work took "), logged

# An exception inside still stops the watch and propagates.
logged.clear()
try:
    with longrun.Watch("failing work", every=5):
        raise ValueError("boom")
except ValueError:
    pass
else:
    raise AssertionError("the exception propagates")
time.sleep(0.1)
assert logged == [], "the watch stopped with the work"

assert longrun._took(45) == "45 s"
assert longrun._took(185) == "3 min 5 s"
assert longrun._took(2 * 3600 + 7 * 60) == "2 h 7 min"
print("long-running work test passed ✓")
print("\nAll long-running work tests passed ✓")

"""Log lines that reach the terminal have file names escaped, like the log file.

With --read-only, the log file isn't set up (it would be a write), so an
error goes to stderr through Python's fallback handler; so does anything
logged before the log file is set up. A file's name is the file's own,
hostile text: an escape sequence in it would act on the terminal there.

Checked here, in a fresh Python with no logging set up, as a --read-only run
starts: a hostile name logged by Ensign reaches stderr escaped, the line
still says what happened, and a name that isn't valid UTF-8 doesn't break it.
The same for an exception nothing catches: its traceback is printed escaped.

    python3 tests/readonly_log_test.py
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CODE = r"""
import logging, sys
import ensign_scan.cli   # as the entry point imports it; nothing is set up yet
name = "/tmp/evil\x1b]0;TITLE\x07\x1b[2K\x1b[1Aname‮\nforged line"
logging.getLogger("ensign_scan.sigmatch").error("slow search in %s", name)
logging.getLogger("ensign_scan.scanner").error("stat failed for %s", "/tmp/caf" + "\udce9.txt")
"""

run = subprocess.run([sys.executable, "-c", CODE], cwd=ROOT, capture_output=True)
assert run.returncode == 0, run.stderr.decode(errors="replace")
err = run.stderr
assert b"\x1b" not in err and b"\x07" not in err, f"control characters reached the terminal raw: {err!r}"
assert "‮".encode() not in err, f"a bidirectional override reached the terminal raw: {err!r}"
lines = err.decode().splitlines()
assert len(lines) == 2, f"a newline in a name starts no new line: {lines}"
assert lines[0].startswith("slow search in /tmp/evil\\x1b]0;TITLE"), lines
assert "forged line" in lines[0], "the rest of the name is still there, escaped"
assert lines[1] == "stat failed for /tmp/caf\\xe9.txt", lines
print("read-only log line test passed ✓")

# An exception nothing catches: Python prints its traceback to stderr, with its
# message, which often holds a path. Same rule: escaped, and still a traceback.
CRASH = r"""
import ensign_scan.cli
from ensign_scan.fsutil import NotScannable
raise NotScannable("/tmp/evil\x1b[2K\x1b[1Aname\nforged: not a regular file")
"""
run = subprocess.run([sys.executable, "-c", CRASH], cwd=ROOT, capture_output=True)
err = run.stderr
assert run.returncode == 1, (run.returncode, err)
assert b"\x1b" not in err, f"an exception's message reached the terminal raw: {err!r}"
text = err.decode()
assert text.startswith("Traceback (most recent call last):"), text
assert text.rstrip("\n").splitlines()[-1].startswith("ensign_scan.fsutil.NotScannable: /tmp/evil\\x1b[2K"), text
assert "\\nforged: not a regular file" in text, "the newline in the message is escaped, not a new line"
print("uncaught exception test passed ✓")
print("All read-only log tests passed ✓")

"""Test helper: stand in for clamscan with a test's fake clamd.

Every verdict comes from clamscan, through Scanner.run_clamscan, and the
tests' fake clamds decide what a file is (by its content, or its name).
route() makes each Scanner ask its own clamd -- `scanner.clamd.scan_fd(fd,
label)` -- about each file instead, with the file's own path as the label,
the way a scan used to pass it to clamd. In-memory files (the sweep's
slices, a report's sample) get the run's label. The signature folder isn't
checked (the tests' folders are their own temporary ones).

restore() puts the real clamscan back.
"""
from __future__ import annotations

import dataclasses
import os

import ensign_scan.scanner as scanner_mod
import ensign_scan.sigmatch as sigmatch_mod

_REAL = (scanner_mod.Scanner.run_clamscan, scanner_mod.database_problem, scanner_mod.find_clamscan,
         sigmatch_mod.database_problem)
calls: list[list[int]] = []   # the fds of each run, in order


def is_slice(fd: int) -> bool:
    """An in-memory file (the sweep's slice, a report's sample), not a file on disk."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:")
    except OSError:
        return False


def _label(fd: int, run_label: str) -> str:
    try:
        target = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return run_label
    return run_label if target.startswith("/memfd:") else target


def _run(self, fds, label, on_result=None, digests=None, in_memory=False, rehashed=None):
    calls.append(list(fds))
    out = {}
    for fd in fds:
        outcome = self.clamd.scan_fd(fd, label=_label(fd, label))
        if not outcome.raw.startswith("clamscan: "):   # as the real one words it
            outcome = dataclasses.replace(outcome, raw=f"clamscan: {outcome.raw}")
        out[fd] = outcome
        if on_result is not None:
            on_result(fd, outcome)
    return out


def installed() -> None:
    """Pass the checks a scan makes before it starts (clamscan installed, a
    safe signature folder), on a machine without ClamAV too: the test
    stands in for clamscan itself."""
    scanner_mod.database_problem = lambda folder: None
    sigmatch_mod.database_problem = lambda folder: None   # triage's lookup checks it too
    scanner_mod.find_clamscan = lambda: ("/usr/bin/clamscan", None)


def route() -> None:
    """From now on, every Scanner's clamscan runs ask its own clamd."""
    scanner_mod.Scanner.run_clamscan = _run
    installed()


def restore() -> None:
    (scanner_mod.Scanner.run_clamscan, scanner_mod.database_problem, scanner_mod.find_clamscan,
     sigmatch_mod.database_problem) = _REAL

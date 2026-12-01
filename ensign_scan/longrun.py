"""Work that runs long is logged, never stopped.

Ensign puts accuracy before speed: a clamscan run or a YARA pass that
takes hours still gets its answer. Instead of a time limit, `Watch` logs
that the work is still going every STILL_RUNNING_EVERY seconds, and how
long it took once it ends, so a run that seems stuck can be told apart
from one that is simply slow. The log keeps errors only, so these are
logged at that level, to be seen.
"""

from __future__ import annotations

import logging
import threading
import time

log = logging.getLogger(__name__)

# How often work that is still going says so in the log.
STILL_RUNNING_EVERY = 300.0


def _took(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f} s"
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {secs} s"


class Watch:
    """`with Watch("clamscan of 3 files"): ...` logs every `every` seconds
    while the block runs, and its total time at the end if it ran that
    long. It never interrupts the block."""

    def __init__(self, what: str, every: float | None = None) -> None:
        self.what = what
        self.every = STILL_RUNNING_EVERY if every is None else every
        self._done = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = 0.0

    def _keep_watch(self) -> None:
        while not self._done.wait(self.every):
            log.error("still running: %s, after %s", self.what, _took(time.monotonic() - self._started))

    def __enter__(self) -> Watch:
        self._started = time.monotonic()
        self._thread = threading.Thread(target=self._keep_watch, name="ensign-watch", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._done.set()
        if self._thread is not None:
            self._thread.join()
        took = time.monotonic() - self._started
        if took >= self.every:
            log.error("ran long: %s took %s", self.what, _took(took))

"""
    Core scanning pipeline.

    The pipeline for a tree is a single pass:

        walk (excluded trees pruned) -> stat each file
            -> skip files whose (size, mtime, ctime) match the DB
            -> for the rest, in a thread pool:
                 open once as the user -> hash it
                 -> queue the open descriptor for clamscan, run
                    sandboxed in batches with the limits switched off,
                    each file handed over as an in-memory copy -> upsert
                 (credential files too: a name is the attacker's choice,
                 so it never decides whether a file is scanned. For a
                 credential file, the hash is kept in memory only;
                 see secrets.hash_not_stored)

    Each file is visited exactly once per run. Unchanged files cost one
    stat() call and nothing else: no reads, no hashing, no scan.

    clamscan never opens your files itself: Ensign opens each one with
    your permissions and hands clamscan a copy in memory, so no ACL or
    group grant is needed, and clamscan can't read anything Ensign didn't
    give it. clamd isn't asked for verdicts; its config is read for where
    the signatures are, and it's asked for their version.

    Symlinks to regular files ARE followed and scanned (via stat_or_error, not
    safe_lstat) -- a symlink is a common, low-effort way for something to
    end up outside a scanner's reach, and this is a security tool, so that
    blind spot isn't acceptable by default. Symlinked directories are never
    descended into (os.walk(followlinks=False)), so this can't loop or
    wander outside the configured scan_targets at the directory level.
"""
from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import logging
import os
import stat
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import NamedTuple

from rich import print
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from . import (allowlist, bigrules, filekind, findings, hashsigs, history, memgroup, owndb, pkgcheck, secrets, splitparts,
               yarachild, yaraengine)
from .clamd import (
    DEFAULT_DATABASE_DIR,
    CUT_SHORT_MARK,
    DEFAULT_LIMITS,
    LIMITS_EXCEEDED_PREFIX,
    ClamdClient,
    ClamdLimits,
    ScanOutcome,
    clamscan_user,
    stopped_by_sandbox,
    database_problem,
    find_clamscan,
    handover_room,
    memory_available,
    memory_copy,
    not_all_scanned,
    partly_scanned,
    scan_fds_with_clamscan,
)
from .config import HOME, Config
from .db import make_engine
from .fsutil import (NotScannable, changed_since_open, human_size, is_dir_or_raise, is_scannable, open_for_scan, sha256_fd,
                     shell_quote, shown, stat_or_error)
from .models import (
    ENGINE_CLAMAV,
    ENGINE_CLAMAV_YARA,
    FileRecord,
    ScanStatus,
    open_failed_result,
    path_under,
    utcnow,
)
from .progress import RunProgress

log = logging.getLogger(__name__)


class ClamdUnsafe(RuntimeError):
    """Ensign refuses to scan (see the subclasses)."""


class ClamdRunsAsRoot(ClamdUnsafe):
    """clamd is running as root; Ensign refuses to scan with it."""


class ClamdRunsAsYou(ClamdUnsafe):
    """What answers on clamd's socket runs as the user running Ensign
    (under sudo: the user who ran sudo). A real clamd runs as its own
    account ('clamav'). One running as you is most likely a stand-in:
    any program running as you could start one and point clamd_socket at
    it. It gives no verdicts (clamscan does), but its signature version
    decides when files are scanned again. Ensign refuses it."""


ROOT_CLAMD_MESSAGE = (
    "clamd is running as root. Ensign won't scan with it: clamd parses "
    "untrusted content, so a flaw in it would run with full control of the "
    "machine, and ClamAV itself advises against running it as root. Set "
    "'User clamav' in clamd.conf, then: sudo systemctl restart clamav-daemon"
)


class ClamscanMissing(ClamdUnsafe):
    """clamscan can't be run, so nothing can be scanned: every file is
    scanned by clamscan (see _CLAMSCAN_BATCH)."""


def clamscan_missing_message(why: str) -> str:
    return (f"Ensign scans every file with clamscan, and can't use it here: {why}. clamd alone "
            f"isn't used for verdicts: past most of its limits it skips part of a file and still "
            f"says \"OK\", and those limits can only be lifted on clamscan's command line. "
            f"clamscan is looked for only in the system's own folders ({_SYSTEM_FOLDERS}), never "
            f"in your PATH, and must be a file only root can change. Install ClamAV's command-line "
            f"tools (on Arch they come with the clamav package; on Debian and Ubuntu: sudo apt "
            f"install clamav), then scan again.")


def database_message(folder: str, why: str) -> str:
    return (f"clamscan would load its signatures from {folder}, and that folder isn't safe to "
            f"use: {why}. Anyone who can change it could empty it, and every file would then "
            f"come back \"OK\". It should belong to root or ClamAV's own account (clamav; on "
            f"Fedora, clamupdate) and be writable by no one else, as freshclam keeps it. Fix its ownership, or point clamd's DatabaseDirectory "
            f"at ClamAV's own folder.")


_SYSTEM_FOLDERS = "/usr/local/sbin, /usr/local/bin, /usr/sbin, /usr/bin, /sbin, /bin"


def no_clamav_user_message(why: str) -> str:
    return (f"Ensign scans every file with clamscan, and under sudo it runs clamscan as the "
            f"'clamav' user, never as root (it parses untrusted files). There is {why}. Run "
            f"Ensign without sudo, or create the user ClamAV's packages normally create.")


def _clamscan_found() -> bool:
    return find_clamscan()[0] is not None


def own_clamd_message(uid: int, socket_path: str) -> str:
    return (
        f"What answers on clamd's socket ({socket_path}) runs as your own user "
        f"(uid {uid}). A real clamd runs as its own account ('clamav'), so this is "
        "most likely something else: a program running as you could start one to "
        "choose when files are scanned again. Ensign won't scan with it. See what owns the "
        # Quoted for the shell: the path comes from a config that, unprotected,
        # anything running as you can write, and this line is meant to be pasted.
        f"socket with: ss -xlp | grep -F -- {shell_quote(socket_path)}, and check "
        "clamd_socket in your config."
    )


def _own_uids() -> set[int]:
    """The accounts a clamd must not run as, besides root: the one running
    Ensign, and under sudo the one who ran sudo."""
    uids = {os.geteuid()}
    sudo_uid = os.environ.get("SUDO_UID", "")
    if sudo_uid.isdigit():
        uids.add(int(sudo_uid))
    uids.discard(0)   # root has its own refusal and message
    return uids


@dataclass(frozen=True)
class IntegrityChange:
    """An INTEGRITY_WATCHED file (authorized_keys, ~/.ssh/config, ...)
    whose contents differ from the last run."""
    path: str
    old_hash: str
    new_hash: str

_STATUS_SYMBOLS = {
    ScanStatus.CLEAN.value: "[green]✓[/green]",
    ScanStatus.INFECTED.value: "[red]![/red]",
    ScanStatus.ERROR.value: "[yellow]✗[/yellow]",
    ScanStatus.PENDING.value: "?",
    ScanStatus.CLASSIFIED.value: "[dim]•[/dim]",
    ScanStatus.INCOMPLETE.value: "[yellow]~[/yellow]",
    ScanStatus.ALLOWED.value: "[cyan]○[/cyan]",
}

# Workers (they open, hash and queue files; clamscan scans them): never
# more than this.
_MAX_WORKERS = 12

# Every file is scanned by clamscan, never judged by clamd: clamd skips part
# of a scan past most of its limits and still says "OK" (clamd.py,
# CLAMSCAN_LIMITS), and those limits can only be lifted per run, on
# clamscan's command line. Files are queued and scanned in batches of up
# to this many, or until a batch holds this many bytes, whichever comes
# first. Each run loads the whole signature database (seconds, and a GB or
# so of memory), so a batch is large; but a run scans its files one after
# another on one core, so bytes cap it too (scan time follows size), and
# no single run turns into hours of work at the end. Every queued file
# holds an open descriptor until its run, so the count is also cut down to
# what the open-file limit allows (_ClamscanPool).
_CLAMSCAN_BATCH = 1000
# Verdicts that must come from clamscan to be kept (_collect_changed_files).
_CLAMSCAN_VERDICTS = (ScanStatus.CLEAN.value, ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value)
# Descriptors kept free for everything besides queued files (the
# database, workers' open files, clamscan's pipes), and how high the
# open-file limit is raised when the hard limit is "unlimited".
_FD_RESERVE = 512
_FD_CEILING = 1 << 20
_CLAMSCAN_BATCH_BYTES = 8 * 2**30
# How clamd.py words a file clamscan crashed on (_run_until_done).
_CRASHED = "stopped while scanning this file"
# The most clamscan will read of any one file: ClamAV can't scan past about
# 2 GiB and refuses larger files without reading them. So a bigger file
# counts as this much towards a batch -- otherwise one 8 GiB file would
# fill a batch on its own, and cost a whole signature load just to be told
# "too big". clamscan still gives the answer, so if ClamAV ever lifts its
# ceiling, those files simply get scanned.
_CLAMSCAN_MAX_READ = 2**31


def _scan_cost(size: int) -> int:
    """How many bytes clamscan will actually read of a file this size."""
    return min(size, _CLAMSCAN_MAX_READ)
# A clamscan run has no time limit: a long one is logged (longrun.Watch),
# never stopped. ClamAV itself stops scanning any one file after two
# minutes (MaxScanTime) and reports the rest as not scanned. Large files are
# what clamscan is used for here, and a large file can honestly need longer,
# so that per-file limit is switched off (0) too.
_CLAMSCAN_MAX_SCANTIME_MS = 0
_SCAN_TIME_EXCEEDED = f"{LIMITS_EXCEEDED_PREFIX}.MaxScanTime"
# Running clamscans side by side. Each loads its own copy of the
# signatures, about what clamd holds; that figure (with this margin) is
# what another clamscan needs. Two limits, both checked before each one
# starts: together they may use at most clamscan_memory_percent of total
# RAM (a fixed budget, however much is free), and another must fit in
# what is free right now after a reserve kept for everything else on the
# machine -- the larger of 2 GiB and 10% of RAM.
_CLAMSCAN_MEMORY_MARGIN = 1.25
_CLAMSCAN_FALLBACK_MEMORY = 1536 * 2**20  # if clamd's own use can't be read
_MEMORY_RESERVE_MIN = 2 * 2**30
_MEMORY_RESERVE_FRACTION = 0.10
# A clamscan takes a while to load its signatures, and until it has, free
# memory doesn't show it. One started this recently counts as using its
# share already.
_CLAMSCAN_LOADING_SECONDS = 60.0
# Auto: at most this many at once. Each scans on one core, and counts
# against cpu_share alongside the scan workers.
_CLAMSCAN_AUTO_MAX = 8

# The sweep (sweep_huge()): files ClamAV can't scan whole are read in slices
# of this size, each scanned by clamscan like any file. Slices overlap, so a
# signature cut in two by a slice boundary is still found whole in one of
# them. Up to _SWEEP_SLICES_PER_RUN of them go to one clamscan run, as
# memory allows.
_SWEEP_SLICE_MAX = 256 * 2**20
_SWEEP_SLICES_PER_RUN = 16
_SWEEP_OVERLAP_MAX = 2**20
# scan_result of a file the sweep flagged ("sweep: ... FOUND ..."), and of
# one it swept and found nothing in ("swept: ..."). The rescan passes leave
# sweep verdicts alone: a whole-file rescan can't see what the sweep saw,
# and would quietly turn "infected" back into "not fully scanned".
SWEEP_HIT_PREFIX = "sweep: "
SWEPT_PREFIX = "swept: "
# scan_result of a file clamscan couldn't be run on (not installed, or root
# with no clamav user): recorded as not fully scanned, with the reason.
NOT_SCANNED_PREFIX = "not scanned: "
# In a "swept:" result: the YARA pass ran too. A file swept without it is
# swept again once the rules are there.
SWEPT_YARA_MARK = "and by YARA"
# In a "sweep:" hit: the file's own hash matched one of ClamAV's whole-file
# hash signatures (hashsigs.py). In a "swept:" result: those were checked.
SWEEP_HASH_MARK = "matches this ClamAV hash signature"
SWEPT_HASH_MARK = "hash signatures checked"
_HEURISTIC_PREFIX = "Heuristics."


@dataclass
class _Queued:
    """A file waiting for clamscan: hashed, and still open."""
    path: Path
    st: os.stat_result
    fd: int          # -1 once closed
    digest: str
    real_path: str = ""  # what the kernel says was opened (secrets.hash_not_stored)
    mismatch: str | None = None  # secrets.format_mismatch, worked out when it was opened
    kind: str | None = None      # filekind.kind of its first bytes, read when it was opened
    split: str | None = None     # splitparts: why ClamAV can't scan it whole, seen as it was hashed
    fd_was: int = -1  # the number it had, to look up its clamscan result
    recorded: bool = False   # its result is in the database (or kept as unsaved)

    def __post_init__(self) -> None:
        self.fd_was = self.fd


def _sweep_hits(found: list[tuple[str, int, int]], hash_hits: list[tuple[str, str]],
                yara_hits: list[tuple[str, int | None]], size: int) -> list[tuple[tuple[str, str], str]]:
    """Every signature the sweep found in one file, each once, as
    ((name, engine), where it was found): the slices' first (by offset),
    then the hash signatures, then the YARA pass's."""
    hits: list[tuple[tuple[str, str], str]] = []
    seen: set[tuple[str, str]] = set()

    def add(pair: tuple[str, str], said: str) -> None:
        if pair not in seen:
            seen.add(pair)
            hits.append((pair, said))

    for name, start, end in sorted(found, key=lambda f: (f[1], f[0])):
        add((name, ENGINE_CLAMAV), f"in bytes {start}-{end} of {size}")
    for name, algo in hash_hits:
        add((name, ENGINE_CLAMAV), f"(the file's {algo.upper()} {SWEEP_HASH_MARK})")
    for name, at in yara_hits:
        where = f"at byte {at} of {size}" if at is not None else f"in its {size} bytes"
        add((name, ENGINE_CLAMAV_YARA),
            f"{where} by YARA, using Ensign's translation of this ClamAV signature")
    return hits


_SWEEP_WHOLE = " ClamAV can't scan this file whole."


def sweep_hit_places(result: str) -> dict[str, str]:
    """{signature: where the sweep found it} from a sweep hit's result text
    (as _sweep_one words it: the first after SWEEP_HIT_PREFIX, the others
    after "Also found:"). Signature names have no spaces, and no "where"
    has a semicolon. Empty for anything else."""
    whole = _SWEEP_WHOLE.rstrip(".")   # before 0.12.1: "...whole; the sweep found..."
    if not result.startswith(SWEEP_HIT_PREFIX) or " FOUND" not in result:
        return {}
    first, _, rest = result[len(SWEEP_HIT_PREFIX):].partition(whole)
    name, _, said = first.partition(" FOUND")
    places = {name: said.lstrip(": ").rstrip(".")}   # before 0.12.1, a hash hit was "FOUND: the..."
    also = rest.partition(" Also found: ")[2].partition(". YARA matched ")[0].rstrip(".")
    for entry in filter(None, also.split("; ")):
        other, _, where = entry.partition(" ")
        places.setdefault(other, where)
    return places


def _close_queued(batch: list[_Queued]) -> None:
    """Close each queued file's descriptor exactly once. A number is marked
    closed as soon as it is: the kernel hands closed numbers straight out
    again, to another file, clamd's socket or the database, and closing one
    a second time would close that instead."""
    for item in batch:
        if item.fd >= 0:
            fd, item.fd = item.fd, -1
            with contextlib.suppress(OSError):
                os.close(fd)


def _not_from_sweep():
    """Rows the sweep hasn't judged (scan_result neither "sweep:" nor
    "swept:"). A whole-file rescan of the others can't learn anything --
    ClamAV refuses them again -- and would only wipe the sweep's verdict;
    the sweep re-checks them itself when the signatures move on. NULL
    counts as not judged: NOT LIKE alone would drop NULL rows."""
    return or_(FileRecord.scan_result.is_(None),
               and_(~FileRecord.scan_result.like(f"{SWEEP_HIT_PREFIX}%"),
                    ~FileRecord.scan_result.like(f"{SWEPT_PREFIX}%")))


def _file_hashes(fd: int, size: int, algorithms: set[str]) -> dict[str, str]:
    """{algorithm: hex} of the open file's first `size` bytes, in one read.
    Raises OSError if it can't be read whole."""
    hashers = {algo: hashlib.new(algo) for algo in algorithms}
    if not hashers:
        return {}
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(8 * 2**20, size - offset), offset)
        if not chunk:
            raise OSError(f"the file ended at byte {offset} of {size}")
        for h in hashers.values():
            h.update(chunk)
        offset += len(chunk)
    return {algo: h.hexdigest() for algo, h in hashers.items()}


def _sweep_slices(size: int, slice_size: int, overlap: int) -> list[tuple[int, int]]:
    """(start, end) byte ranges covering 0..size, each at most slice_size
    long, each overlapping the next by `overlap` bytes."""
    if size <= 0:
        return []
    step = slice_size - overlap
    ranges, start = [], 0
    while True:
        end = min(start + slice_size, size)
        ranges.append((start, end))
        if end >= size:
            return ranges
        start += step


def _memory_budget_text(percent: int, mem: tuple[int, int] | None, group: memgroup.GroupLimit) -> str:
    """The clamscan plan line's memory part: a share of RAM, or of the limit
    on Ensign's control group when that's what memory_available() used."""
    if mem is None:
        return ""
    total = mem[1]
    share = human_size(total * percent // 100)
    if group.size is not None and group.size == total:
        return f", {percent}% of its {human_size(total)} memory limit ({share}) at most"
    return f", {percent}% of RAM ({share}) at most"


def _memory_limit_note(group: memgroup.GroupLimit) -> str | None:
    if group.problem is None:
        return None
    return (f"Memory: a limit on the group Ensign runs in (systemd's MemoryMax, a container's) couldn't be "
            f"read ({group.problem}), so memory is planned from RAM alone. If there is a lower limit, "
            f"the run may be stopped for memory.")


class _ClamscanPool:
    """Runs batches of files through clamscan beside the scan workers,
    as many at once as free memory allows.

    The scan workers hand a full batch to submit() and carry on with the
    next files; they never wait for clamscan itself. They wait
    only if batches pile up faster than clamscan gets through them (more
    than `limit + 1` waiting or running): every queued file is an open
    descriptor, and this caps how many are open.

    Before each clamscan starts, memory is read again. It starts only if
    all of them together, it included, stay within `memory_percent` of
    total RAM, and another copy of the signatures fits in what is free
    (MemAvailable) with the reserve left over. The first always starts, so
    large files always get scanned.
    """

    def __init__(self, limit: int, per_copy: int, run_batch, memory_percent: int = 25,
                 cpu_allows=None, workers: int = 1, on_failed=None) -> None:
        self.limit = max(1, limit)
        self.per_copy = per_copy
        self.memory_percent = memory_percent
        # cpu_allows(running) -> may another start, given `running` already?
        self._cpu_allows = cpu_allows or (lambda running: True)
        self._run_batch = run_batch
        # on_failed(batch, exc): a batch raised past run_batch's own handling;
        # its files that got no result must still be said, never left as they were.
        self._on_failed = on_failed
        self._cond = threading.Condition()
        self._pending = 0                  # submitted, not finished
        self._started: dict[int, float] = {}  # running: thread id -> start time
        self.peak = 0                      # most running at once (for tests and the summary)
        # Files to a batch. Every queued file holds an open descriptor until
        # its batch is done, and at most this many batches' worth are open:
        # limit + 1 submitted (running or waiting, see submit), one more for
        # each worker waiting in submit with a full batch, and the one being
        # filled; plus, for each running batch, its in-memory copies
        # (Scanner.run_clamscan). The soft open-file limit is raised as far
        # as the hard one allows, and batches are made small enough to fit
        # in it, however small that is: a scan never opens more than the
        # limit allows (each file it couldn't open would be an error).
        self.slots = (self.limit + 1) + max(1, workers) + 1 + self.limit
        open_limit = _raise_fd_limit(None)
        fit = (open_limit - _FD_RESERVE) // self.slots if open_limit else _CLAMSCAN_BATCH
        self.batch_files = max(1, min(_CLAMSCAN_BATCH, fit))
        self.open_limit = open_limit

    def submit(self, batch: list[_Queued]) -> None:
        with self._cond:
            while self._pending >= self.limit + 1:
                self._cond.wait()
            self._pending += 1
        threading.Thread(target=self._run, args=(batch,), daemon=True,
                         name="ensign-clamscan").start()

    def wait(self) -> None:
        """Block until every submitted batch is done."""
        with self._cond:
            while self._pending:
                self._cond.wait()

    def _memory_allows_another(self) -> bool:
        mem = memory_available()
        if mem is None:
            return False  # can't tell: one at a time
        available, total = mem
        budget = total * self.memory_percent // 100
        if (len(self._started) + 1) * self.per_copy > budget:
            return False  # the fixed budget: never more than this, however much is free
        reserve = max(_MEMORY_RESERVE_MIN, int(total * _MEMORY_RESERVE_FRACTION))
        now = time.monotonic()
        loading = sum(1 for t in self._started.values() if now - t < _CLAMSCAN_LOADING_SECONDS)
        return available - loading * self.per_copy - reserve >= self.per_copy

    def _run(self, batch: list[_Queued]) -> None:
        me = threading.get_ident()
        with self._cond:
            while self._started and not (len(self._started) < self.limit
                                         and self._cpu_allows(len(self._started))
                                         and self._memory_allows_another()):
                # woken when a clamscan finishes; checked again every few
                # seconds anyway, since memory can free up elsewhere too
                self._cond.wait(timeout=5)
            self._started[me] = time.monotonic()
            self.peak = max(self.peak, len(self._started))
            running = len(self._started)
        try:
            self._run_batch(batch, running)
        except Exception as exc:  # a batch must never take the scan down with it
            log.exception("clamscan batch failed")
            _close_queued(batch)
            if self._on_failed is not None:
                self._on_failed(batch, exc)
        finally:
            with self._cond:
                del self._started[me]
                self._pending -= 1
                self._cond.notify_all()


def _raise_fd_limit(wanted: int | None) -> int | None:
    """Raise this process's open-file limit (the soft limit, up to the hard
    one) to `wanted`, or (None) as far as the hard limit allows: queued
    files are open descriptors. Returns the soft limit now in force, or
    None if it can't be read (or has no limit)."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if wanted is None:
            wanted = _FD_CEILING if hard == resource.RLIM_INFINITY else hard
        if soft != resource.RLIM_INFINITY and soft < wanted:
            target = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        return None if soft == resource.RLIM_INFINITY else soft
    except (ImportError, OSError, ValueError):
        return None


class _Known(NamedTuple):
    """What the DB remembers about a file, for change detection."""
    size: int | None
    mtime_ns: int
    ctime_ns: int | None
    status: str | None
    sig_version: int | None
    # Scanned by clamscan rather than judged by clamd (scan_result starts
    # "clamscan:"). clamd's "OK" can hide a scan cut short, so a verdict
    # from it is scanned again -- see _collect_changed_files.
    by_clamscan: bool = False
    # Recorded as INCOMPLETE because clamscan couldn't be run (not
    # installed, or root with no clamav user): scan_result "not scanned:".
    clamscan_missing: bool = False
    # A verdict from the sweep (scan_result "sweep: ..."): only the sweep
    # itself, or a change to the file, may replace it.
    by_sweep: bool = False
    # Recorded as INCOMPLETE because ClamAV's two-minute per-file limit cut
    # the scan short (older versions of Ensign left that limit on).
    scan_time_exceeded: bool = False
    # Recorded as INCOMPLETE because a --clamscan-debug run saw ClamAV skip
    # part of it (clamd.CUT_SHORT_MARK): rescanned as signatures move on,
    # like a clean file.
    cut_short: bool = False


@dataclass(frozen=True)
class UnsavedResult:
    """A file Ensign looked at but could not record in its database.

    Kept in memory for the end-of-run report, so a result -- above all an
    infection -- is still reported and alerted on even though the database
    write failed (a full disk, a locked or damaged database). Without this,
    a failed write would turn a detection into "nothing found".
    """
    path: str
    status: str            # "infected", "clean", "error", "classified", or "not scanned"
    threat_name: str | None
    error: str


@dataclass
class TreeStats:
    seen: int = 0
    unchanged: int = 0
    processed: int = 0
    failed: int = 0
    excluded_dirs: int = 0
    # Directories Ensign could not look inside, so nothing in them was
    # scanned: path -> reason. A dict so a directory reached twice (by
    # overlapping scan targets) is recorded once.
    unreadable_dirs: dict[str, str] = field(default_factory=dict)
    # Paths skipped because stat() said "No such file or directory": broken
    # symlinks (Steam's runtime folders are full of them) and files that
    # vanished mid-walk. A set so overlapping scan targets count each once.
    missing: set[str] = field(default_factory=set)
    # Unchanged files queued for a rescan only because the signature
    # database has moved on since they were last scanned.
    sig_rescan: int = 0
    # Unchanged large files clamd once called clean without scanning them
    # (Ensign 0.4.0 and older trusted that "OK"): rescanned once, by clamscan.
    limits_recheck: int = 0
    # Unchanged files that are recorded but have no verdict yet ("pending":
    # hashed by a --no-scan run and never scanned since).
    never_scanned: int = 0


class Scanner:
    def __init__(self, config: Config, clamd: ClamdClient | None = None, read_only: bool = False):
        self.config = config
        # read_only (--read-only): the database can't be changed (db.py), and
        # nothing here tries to.
        self.read_only = read_only
        self.engine = make_engine(config.db_url, config.decisions_db, read_only=read_only)
        self._known_target = False   # see scan_tree: new files are listed under a target scanned before
        self._memory_noted = False   # see _note_memory_limit
        if not config.never_open_credentials and not read_only:
            self._unclassify()
        self.clamd = clamd or ClamdClient(config.clamd_socket)
        self._workers: int | None = None
        # Signature DB version for the current scan_tree run; None = unknown
        # or not scanning. Fixed at the start of a run so every file is
        # stamped with the same (possibly slightly old, never too new)
        # version -- if clamd reloads mid-run, the next run rescans.
        self._sig_version: int | None = None
        # prepare_clamd() has run its checks, and they passed.
        self._prepared = False
        self._prepare_lock = threading.Lock()
        # Watched SSH files that changed this run; appended from worker
        # threads, read by the CLI after the scan.
        self.integrity_changes: list[IntegrityChange] = []
        self._integrity_lock = threading.Lock()
        # Results that couldn't be saved (see UnsavedResult), for the report.
        self.unsaved: list[UnsavedResult] = []
        self._unsaved_lock = threading.Lock()
        # Watched files that didn't exist at the last scan of a tree that
        # had been scanned before: a new authorized_keys is a change too.
        self._watched_new: set[str] = set()
        # clamd's config (where the signatures are), read by
        # prepare_clamd(); None until then.
        self.limits: ClamdLimits | None = None
        # Files waiting for clamscan, and the clamscans running them.
        self._queued: list[_Queued] = []
        self._queued_bytes = 0  # total size of the files in self._queued
        self._queue_lock = threading.Lock()
        self._clamscans: _ClamscanPool | None = None
        self._allowed_keys: set[tuple[str, str, str]] | None = None  # see _allowed()
        self._finding_ids: set[int] | None = None   # see _has_findings()
        # Scan workers busy on a file right now: they share the CPU budget
        # with the clamscans.
        self._busy_workers = 0
        self._busy_lock = threading.Lock()
        self._worker_state = threading.local()  # .busy: this thread is counted in _busy_workers
        # The running pass's progress line (its advance()), for files that
        # finish in a clamscan batch; None outside a pass.
        self._advance = None
        self._warned_clamscan: set[str] = set()
        self._warned_by_path = False   # said once: a file was read by path (run_clamscan)
        # --clamscan-debug: read clamscan's debug log for parts of a file ClamAV
        # skipped while still saying "OK" (clamd.cut_short_reasons).
        self.clamscan_debug = False
        # (path, hash) -> scan_result, for files an earlier --clamscan-debug
        # run found ClamAV didn't scan all of (_cut_short_before); read once.
        self._cut_short_known: dict[tuple[str, str], str] | None = None
        # fd -> the hash of the copy clamscan read, for files that changed
        # between being hashed and being scanned (run_clamscan).
        self._rehashed: dict[int, str] = {}
        # YARA rules for what the sweep misses (bigrules.py), loaded by
        # prepare_big_rules() before a run that sweeps; None: sweep only.
        self.big_rules: bigrules.Loaded | None = None
        # The rules exist and the sweep may compile them (prepare_big_rules
        # checks them before the scan, compiling them only once a file
        # actually needs them).
        self._big_rules_available = False
        # The child processes that run the YARA pass, during a sweep (yarachild.py).
        self._yara_worker: yarachild.Worker | None = None
        # Why there's no YARA pass this sweep though there are rules (no
        # Landlock, say), for each swept file's notes; None otherwise.
        self._yara_blocked: str | None = None
        # ClamAV's database folder (_rules_db_dir), once known.
        self._db_dir: Path | None = None
        # ClamAV's whole-file hash signatures that can match a swept file
        # (hashsigs.py), read when a sweep starts; None: not checked.
        self._hash_sigs: hashsigs.HashSigs | None = None

    def prepare_clamd(self) -> None:
        """Check, once, before the first file is scanned, that it can be.

        Files are scanned by clamscan (see _CLAMSCAN_BATCH); clamd gives the
        signature version, its database folder and its memory use. Raises
        ClamscanMissing if clamscan can't be run (not installed, or Ensign
        runs as root and there is no clamav user to run it as),
        ClamdRunsAsRoot if clamd runs as root, and ClamdRunsAsYou if it
        runs as the user running Ensign (fail closed: nothing is scanned).
        """
        with self._prepare_lock:  # worker threads may all arrive at once
            if not self._prepared:
                self._check_clamd()
                limits = self._read_limits()
                self._check_clamscan(limits)
                self.limits = limits
                self._prepared = True

    @staticmethod
    def _check_clamscan(limits: ClamdLimits) -> None:
        command, why = find_clamscan()
        if command is None:
            raise ClamscanMissing(clamscan_missing_message(why))
        try:
            clamscan_user()
        except LookupError as exc:
            raise ClamscanMissing(no_clamav_user_message(str(exc))) from None
        folder = limits.database_dir or DEFAULT_DATABASE_DIR
        why = database_problem(folder)
        if why:
            raise ClamscanMissing(database_message(folder, why))

    def _read_limits(self) -> ClamdLimits:
        reader = getattr(self.clamd, "limits", None)  # test doubles may not have it
        try:
            limits = reader() if reader is not None else DEFAULT_LIMITS
        except Exception as exc:  # never let this stop a scan: the defaults are safe
            log.error("could not read clamd's limits: %s", exc)
            limits = DEFAULT_LIMITS
        if limits.source.startswith("ClamAV defaults") and reader is not None:
            print(f"[dim]Couldn't read clamd's config ({shown(limits.source)}): clamscan uses "
                  f"ClamAV's usual signature folder, {DEFAULT_DATABASE_DIR}.[/dim]")
        return limits

    def _note_memory_limit(self) -> None:
        """Once a run: say if the memory limit on Ensign's control group
        couldn't be read, since memory is then planned from RAM alone."""
        if not self._memory_noted:
            self._memory_noted = True
            note = _memory_limit_note(memgroup.group_limit())
            if note:
                print(f"[yellow]{shown(note)}[/yellow]")

    @staticmethod
    def _clamscan_usable() -> bool:
        if not _clamscan_found():
            return False
        try:
            clamscan_user()
        except LookupError:
            return False
        return True

    def _cut_short_before(self, path: Path, digest: str) -> str | None:
        """An earlier --clamscan-debug run's "ClamAV didn't scan all of it"
        for this very content, or None. A run without --clamscan-debug can't
        see that, so its "OK" doesn't replace it: the file stays not fully
        scanned until it changes or a --clamscan-debug run says otherwise."""
        if self._cut_short_known is None:
            with self._prepare_lock:
                if self._cut_short_known is None:
                    with Session(self.engine) as session:
                        rows = session.query(FileRecord.filepath, FileRecord.file_hash,
                                             FileRecord.scan_result).filter(
                            FileRecord.scan_status == ScanStatus.INCOMPLETE.value,
                            FileRecord.scan_result.like(f"%{CUT_SHORT_MARK}%")).all()
                    self._cut_short_known = {(p, h): r for p, h, r in rows if h}
        return self._cut_short_known.get((str(path), digest))

    def _allowed(self) -> set[tuple[str, str]]:
        """Your allowances (allowlist.py), read once per run."""
        if self._allowed_keys is None:
            with self._prepare_lock:
                if self._allowed_keys is None:
                    self._allowed_keys = allowlist.allowed_keys(self.engine)
        return self._allowed_keys

    def _has_findings(self, file_id: int | None) -> bool:
        """Whether a file has findings that aren't gone. Read once per run
        and kept up to date by _upsert_file, so the millions of clean
        results of a big scan don't each ask the database (findings are
        only ever about flagged files). One run at a time (runlock.py)."""
        if file_id is None:
            return False
        if self._finding_ids is None:
            with self._prepare_lock:
                if self._finding_ids is None:
                    self._finding_ids = findings.file_ids(self.engine)
        return file_id in self._finding_ids

    def _check_clamd(self) -> None:
        uid = self.clamd.daemon_uid()
        if uid == 0:
            raise ClamdRunsAsRoot(ROOT_CLAMD_MESSAGE)
        if uid is not None and uid in _own_uids():
            raise ClamdRunsAsYou(own_clamd_message(uid, self.config.clamd_socket))
        if uid is None:
            print("[yellow]! Couldn't confirm which user clamd runs as (no access to "
                  "its /proc entry). Continuing; check with: ps -o user= -C clamd[/yellow]")

    @property
    def workers(self) -> int:
        """
        Resolved lazily on first access, so maintenance commands
        that never scan (--purge-missing, --suggest-fixes) don't pay
        for a clamd connection they don't need."""
        if self._workers is None:
            self._workers = self._resolve_workers()
        return self._workers

    def _resolve_workers(self) -> int:
        """
        Pick the worker-pool size for this machine.

        An explicit max_workers in the config always wins. Otherwise
        (max_workers = 0, "auto"), the CPU budget (cpu_share), capped by
        the CPU count and _MAX_WORKERS. Workers open, hash and queue files;
        clamscan does the scanning, and shares the same budget.

        The floor is always 1: even on a single-core machine this never
        returns 0, and files are processed one at a time through the same
        ThreadPoolExecutor path.
        """
        if self.config.max_workers > 0:
            return self.config.max_workers
        cpus = os.cpu_count() or 4
        return max(1, min(cpus, _MAX_WORKERS, self.cpu_budget()))

    def cpu_budget(self) -> int:
        """How many CPU threads a scan may keep busy: cpu_share percent of
        them, at least 1. The scan workers and the clamscans share it."""
        return max(1, (os.cpu_count() or 2) * self.config.cpu_share // 100)

    def _cpu_allows_clamscan(self, running: int) -> bool:
        """Another clamscan may start if it, those already running, and the
        scan workers busy right now all fit in the CPU budget."""
        with self._busy_lock:
            busy = self._busy_workers
        return running + busy + 1 <= self.cpu_budget()

    # ------------------------------------------------------------------
    # Tree scanning
    # ------------------------------------------------------------------

    def scan_tree(self, root: Path | str, scan: bool = True) -> TreeStats:
        """Scan every new or changed regular file under `root`."""
        root = Path(os.path.abspath(root))  # stored paths must be absolute; see cli.main
        stats = TreeStats()
        try:
            is_dir = is_dir_or_raise(root)   # from Python 3.14, is_dir() is False for every error
        except OSError as exc:
            print(f"[yellow]Skipping {shown(root)}: it can't be reached "
                  f"({shown(exc.strerror or type(exc).__name__)})[/yellow]")
            return stats
        if not is_dir:
            print(f"[yellow]Skipping {shown(root)}: not a directory[/yellow]")
            return stats
        # New files go on the package check list only under a target scanned
        # before: a first scan would list every file in it.
        with Session(self.engine) as session:
            self._known_target = session.query(FileRecord.id).filter(
                path_under(FileRecord.filepath, str(root))).first() is not None

        if scan:
            self.prepare_clamd()
        self._sig_version = self.clamd.signature_version() if scan else None
        known = self._load_known_files(root)
        candidates = self._collect_changed_files(root, known, stats, scan)

        print(
            f"  {stats.seen} files seen · "
            f"{stats.unchanged} unchanged · "
            f"{stats.excluded_dirs} excluded · "
            f"[bold]{len(candidates)} to process[/bold]"
            + (f" ({stats.sig_rescan} because signatures updated)" if stats.sig_rescan else "")
            + (f" ({stats.limits_recheck} scanned before ClamAV's limits were lifted)"
               if stats.limits_recheck else "")
            + (f" ({stats.never_scanned} recorded but never scanned)" if stats.never_scanned else "")
        )
        if candidates:
            results = self._process_all(candidates, scan, "Scan Progress")
            stats.processed = sum(1 for r in results if r is not None)
            stats.failed = len(results) - stats.processed
            print(f"  Completed: {stats.processed}/{len(candidates)} files processed")

        return stats

    def _is_excluded(self, path: Path) -> bool:
        """True if path is inside any configured exclude tree."""
        text = str(path)
        return any(
            text == ex or text.startswith(ex + "/")
            for ex in self.config.excludes
        )

    def _collect_changed_files(
        self, root: Path, known: dict[str, _Known], stats: TreeStats, scan: bool = True
    ) -> list[Path]:
        """Walk once, top-down, returning files that need hashing/scanning.

        `scan` is False for a --no-scan run, which leaves files without a
        verdict alone: it couldn't give them one."""
        candidates: list[Path] = []
        # os.walk silently skips any directory it can't list unless it is
        # given an onerror callback -- without one, a directory Ensign has
        # no permission to read was never scanned and never mentioned.
        walk = os.walk(
            root, topdown=True, followlinks=False,
            onerror=lambda exc: self._on_walk_error(stats, exc),
        )
        for dirpath, dirnames, filenames in walk:
            # Pruning dirnames in place stops os.walk from descending:
            # excluded trees are never entered at all. followlinks=False
            # above also means a symlinked directory is never descended
            # into, regardless.
            kept = []
            for name in dirnames:
                subdir = Path(dirpath) / name
                if self._is_excluded(subdir):
                    stats.excluded_dirs += 1
                else:
                    kept.append(name)
            dirnames[:] = kept

            for name in filenames:
                path = Path(dirpath) / name
                if self._is_excluded(path):
                    continue
                # stat_or_error (not safe_lstat) so a symlink to a regular
                # file is followed and scanned through to its target;
                # a broken symlink or one pointing at a socket/device
                # just becomes None or fails is_scannable, same as any
                # other unreadable/unsuitable path.
                st, err = stat_or_error(path)
                if st is None:
                    if isinstance(err, FileNotFoundError):
                        # Nothing there to scan. Counted, not logged: it
                        # used to log an error per path on every run.
                        stats.missing.add(str(path))
                    else:
                        # Recorded as an error, never left with the verdict an
                        # earlier scan gave it: it couldn't be looked at now.
                        self._note_if_blocked(dirpath, path, stats)
                        self._record_unreadable(path, None, err)
                    continue
                if not is_scannable(st):
                    if not stat.S_ISREG(st.st_mode) and str(path) in known:
                        # Not a file any more (a FIFO, a device) where a scanned
                        # file was: never left with that file's verdict.
                        self._record_unreadable(path, None, NotScannable(errno.EINVAL,
                                                                         "it isn't a regular file now"))
                    continue
                stats.seen += 1
                prev = known.get(str(path))
                if prev is None and known and secrets.is_integrity_watched(str(path)):
                    self._watched_new.add(str(path))
                if prev is None or (prev.size, prev.mtime_ns) != (st.st_size, st.st_mtime_ns):
                    candidates.append(path)
                elif prev.ctime_ns != st.st_ctime_ns:
                    # Includes rows saved before ctime tracking (NULL):
                    # their history can't be vouched for, so they are
                    # rescanned once and get a ctime recorded.
                    candidates.append(path)
                elif scan and prev.status in (None, ScanStatus.PENDING.value):
                    # Hashed by a --no-scan run but never scanned: matching
                    # size and times say the file is the one that was
                    # hashed, not that anything has checked it.
                    stats.never_scanned += 1
                    candidates.append(path)
                elif self._signatures_moved_on(prev):
                    stats.sig_rescan += 1
                    candidates.append(path)
                elif (prev.status in _CLAMSCAN_VERDICTS and not prev.by_clamscan
                      and not prev.by_sweep):
                    # Judged by clamd (before 0.12.1): its "OK" can
                    # hide a scan it cut short, so it's scanned again.
                    stats.limits_recheck += 1
                    candidates.append(path)
                elif prev.clamscan_missing and self.limits is not None and self._clamscan_usable():
                    stats.limits_recheck += 1  # clamscan can be run now; it couldn't before
                    candidates.append(path)
                elif (prev.scan_time_exceeded and prev.status == ScanStatus.INCOMPLETE.value
                      and self.limits is not None and self._clamscan_usable()):
                    stats.limits_recheck += 1  # cut off at two minutes before; no such limit now
                    candidates.append(path)
                else:
                    stats.unchanged += 1
        return candidates

    def _on_walk_error(self, stats: TreeStats, exc: OSError) -> None:
        """os.walk's onerror hook: called when a directory can't be listed.

        Every error goes to the error log, like a file that can't be stat'ed does.
        Only the ones that mean "Ensign was refused" are reported: a
        directory that vanished or was replaced mid-walk (temp files do
        this constantly) isn't a blind spot, just noise.
        """
        log.error("cannot list %s: %s", exc.filename, exc)
        if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
            return
        stats.unreadable_dirs[str(exc.filename)] = f"cannot list: {exc.strerror or exc}"

    def _note_if_blocked(self, dirpath: str, path: Path, stats: TreeStats) -> None:
        """Called when a file inside `dirpath` couldn't be stat'ed.

        A directory with read but no search (x) permission lists fine, so
        os.walk raises nothing -- but every stat() inside it fails, and
        those files would be skipped with only a log line to show for it.
        stat() fails with PermissionError only when a directory on the way
        lacks search permission, and since os.walk got as far as listing
        `dirpath`, the directory at fault is `dirpath` itself. lstat (not
        stat) is the probe so a symlink with a dead or unreachable target
        isn't mistaken for a blocked directory. Runs only on the failure
        path, and records each directory once.
        """
        if dirpath in stats.unreadable_dirs:
            return
        try:
            os.lstat(path)
        except PermissionError:
            stats.unreadable_dirs[dirpath] = (
                "cannot enter: no search (x) permission, files inside were skipped"
            )
        except OSError:
            pass

    def _signatures_moved_on(self, prev: _Known) -> bool:
        """True if a clean file was last scanned under an out-of-date database.

        Only clean verdicts are affected: infected files are already
        re-checked every run, and error/classified rows never got a real
        verdict to go stale. A threshold of 0, or an unknown current
        version, switches this off rather than guessing.
        """
        threshold = self.config.rescan_after_signature_updates
        current = self._sig_version
        # Allowed files too: newer signatures may have fixed the false
        # positive (it turns clean) or flag it with something else (infected).
        if threshold <= 0 or current is None or prev.by_sweep or not (
                prev.status in (ScanStatus.CLEAN.value, ScanStatus.ALLOWED.value)
                or (prev.status == ScanStatus.INCOMPLETE.value and prev.cut_short)):
            return False
        if prev.sig_version is None:
            return True  # clean under an unknown database: can't vouch for it
        # current < stamped means the database went backwards (restored
        # backup, different machine): treat as stale too.
        return current < prev.sig_version or current - prev.sig_version >= threshold

    def _load_known_files(self, root: Path) -> dict[str, _Known]:
        # One query up front instead of one query per file during the walk.
        with Session(self.engine) as session:
            rows = session.query(
                FileRecord.filepath, FileRecord.file_size, FileRecord.mtime_ns,
                FileRecord.ctime_ns, FileRecord.scan_status, FileRecord.sig_version,
                FileRecord.scan_result.like("clamscan:%"),
                FileRecord.scan_result.like(f"{NOT_SCANNED_PREFIX}%"),
                FileRecord.scan_result.like(f"{SWEEP_HIT_PREFIX}%"),
                FileRecord.threat_name == _SCAN_TIME_EXCEEDED,
                FileRecord.scan_result.like(f"%{CUT_SHORT_MARK}%"),
            ).filter(path_under(FileRecord.filepath, str(root))).all()
        return {row[0]: _Known(*row[1:6], bool(row[6]), bool(row[7]), bool(row[8]), bool(row[9]),
                               bool(row[10]))
                for row in rows if row[2] is not None}

    # ------------------------------------------------------------------
    # Single-file pipeline
    # ------------------------------------------------------------------

    def _process_all(self, paths: list, scan: bool, label: str) -> list[str | None]:
        """Run process_file over `paths` in the worker pool, with the live
        progress line pinned under the per-file output. Returns the hashes
        (None for failures) in input order."""
        with RunProgress(label, len(paths), self.workers) as bar:
            # A file queued for clamscan is counted when clamscan's result is
            # recorded, not when it is queued, and the line stays up until
            # the last clamscan is done: the run isn't finished before that.
            self._advance = bar.advance
            try:
                def work(path) -> str | None:
                    with self._busy_lock:
                        self._busy_workers += 1
                    self._worker_state.busy = True
                    try:
                        digest, status = self._process_file(path, scan)
                    finally:
                        self._worker_state.busy = False
                        with self._busy_lock:
                            self._busy_workers -= 1
                    if status != "queued":
                        bar.advance(status)
                    return digest

                with ThreadPoolExecutor(max_workers=self.workers) as pool:
                    results = list(pool.map(work, paths))
                self.scan_queued()
            finally:
                self._advance = None
        return results

    def process_file(self, path: Path | str, scan: bool = True) -> str | None:
        """
        Hash one file, optionally scan it with clamscan, and upsert the
        record, waiting for the scan's result.

        Returns the hash on success, "" for a credential file recorded
        without being read, None on any failure. For many files, use
        _process_all: there each file is queued and scanned in batches.
        """
        digest = self._process_file(path, scan)[0]
        if scan:
            self.scan_queued()
        return digest

    def _process_file(self, path: Path | str, scan: bool = True) -> tuple[str | None, str]:
        """process_file, plus what happened: the second value is the scan
        status ("clean", "infected", "error", "classified", ...), or "skipped" for a file
        that vanished or isn't a regular file, or "failed" if it couldn't be
        hashed or recorded."""
        path = Path(path)
        st, err = stat_or_error(path)
        if st is None:
            # Gone between the walk listing it and this worker reaching it
            # (browser caches, temp files): nothing to scan, and not an
            # error worth logging. Any other failure is still logged.
            if err is not None and not isinstance(err, FileNotFoundError):
                return self._record_unreadable(path, None, err)
            return None, "skipped"
        if not is_scannable(st):
            return None, "skipped"

        if scan:
            self.prepare_clamd()  # no-op after the first call; raises if clamd is unsafe

        try:
            fd, st = open_for_scan(path)
        except NotScannable:
            return None, "skipped"  # swapped for a FIFO/device/empty file mid-run
        except FileNotFoundError:
            return None, "skipped"
        except OSError as exc:
            # Most often a file owned by root or another user. Recorded as
            # an error, never dropped: a silently missing file reads as
            # "scanned, nothing found", and an old "clean" record for it
            # would stay in place for a file nobody can check any more.
            return self._record_unreadable(path, st, exc)
        try:
            # What was actually opened, from the kernel: a symlink could have
            # been re-pointed (at a key, say) since the walk saw it, and this
            # decides whether the hash is stored.
            # A copy of Ensign's own database (owndb) has no name of its
            # own: it stands for the file it was copied from.
            try:
                opened = owndb.original_of(fd) or os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                opened = os.path.realpath(path)
            # never_open_credentials (opt-in): an application's own
            # credential file, confirmed by its first bytes, is recorded
            # without being hashed or scanned. Decided on what was opened.
            # The cheap checks first; the database is asked about a past
            # infection only for a file that would otherwise be skipped,
            # not for every file on the machine.
            if self.config.never_open_credentials and secrets.never_open_candidate(
                    opened, str(HOME), st.st_mode, st.st_uid, os.geteuid()):
                try:
                    head = os.pread(fd, secrets.HEADER_BYTES, 0)
                except OSError:
                    head = b""
                reason = secrets.never_open_reason(opened, str(HOME), st.st_mode, st.st_uid,
                                                   os.geteuid(), head)
                if reason is not None and not self._known_infected(path):
                    return self._record_classified(path, st, reason)
            # Read once, for its hash and for a part of a split archive in it
            # (splitparts.py), which ClamAV, given one file, can't unpack.
            parts = splitparts.PartFinder(read=lambda at, n: os.pread(fd, n, at))
            try:
                digest = sha256_fd(fd, watch=parts.feed)
                split = parts.finish() or splitparts.by_name(path.name)
            except OSError as exc:  # opened, but reading failed (an I/O error, say)
                return self._record_unreadable(path, st, exc)
            # The first bytes: what kind of file it is (filekind.py), and,
            # named like a credential format with a fixed start, whether it is
            # one. pread: the descriptor's offset is left alone. Those
            # bytes hold nothing secret. Unreadable now: no kind (unknown),
            # and the scan itself checks the rest.
            try:
                head: bytes | None = os.pread(fd, max(secrets.HEADER_BYTES, filekind.HEAD_BYTES), 0)
            except OSError:
                head = None
            kind = filekind.kind(head) if head is not None else None
            mismatch = None
            if secrets.has_expected_format(str(path), opened):
                mismatch = secrets.format_mismatch(str(path), opened, head or b"")
            if not scan:
                outcome = None
            else:
                # Queued, still open, for clamscan (see _CLAMSCAN_BATCH):
                # never judged by clamd, whose "OK" can hide a scan it cut
                # short.
                self._queue(_Queued(path, st, fd, digest, opened, mismatch, kind=kind, split=split))
                fd = -1  # the queue owns the descriptor now
                return digest, "queued"
        finally:
            if fd >= 0:
                os.close(fd)
        return self._finish(path, st, digest, outcome, opened, mismatch, checked=True, kind=kind)

    def _finish(
        self, path: Path, st: os.stat_result, digest: str, outcome: ScanOutcome | None,
        real_path: str | None = None, mismatch: str | None = None, checked: bool = False,
        kind: str | None = None,
    ) -> tuple[str | None, str]:
        """Record a hashed (and maybe scanned) file, note SSH-file changes,
        and print its line. checked: its first bytes were just read, and
        `mismatch` (against its name) and `kind` (filekind.py) are the
        answers to store (a sweep result arrives without them, and leaves
        the stored answers alone)."""
        if outcome is not None and outcome.status == ScanStatus.INFECTED and digest:
            # You marked this exact content, flagged by this exact signature
            # from this engine, as a false positive (allowlist.py). It counts
            # as allowed only when every signature found in it is: anything
            # else keeps it infected, a hit from another engine included, and
            # it's named by one you haven't allowed.
            keys = self._allowed()
            found = outcome.signatures or [("Unknown", outcome.engine)]
            still = [s for s in found if allowlist.key(digest, *s) not in keys]
            if not still:
                # Every match allowed. A file ClamAV didn't scan all of stays
                # not fully scanned: the matches were the part it did check.
                outcome = dataclasses.replace(
                    outcome, status=ScanStatus.ALLOWED if partly_scanned(outcome.raw) is None
                    else ScanStatus.INCOMPLETE)
            elif len(still) < len(found):
                outcome = dataclasses.replace(outcome, threat_name=still[0][0], engine=still[0][1],
                                              also=tuple(s for s in found if s != still[0]))
        # A credential file's hash is used above, in memory, and not kept:
        # stored, a hash of a short secret can be confirmed by guessing.
        # Kept once the file is found infected: it's malware then, and
        # --allow matches on it. Stored as "" every time, so a --no-scan
        # run doesn't read the missing hash as a change.
        stored = digest
        real_path = real_path or os.path.realpath(path)
        # A file named like a credential that doesn't start like one isn't
        # that credential, so its hash is kept like any file's.
        # An executable keeps its hash too: it isn't a secret, and before
        # 0.8.6 credential folders' executables were the ones hashed.
        if (digest and mismatch is None and not st.st_mode & 0o111
                and secrets.hash_not_stored(str(path), real_path)) and not findings.has_signatures(outcome):
            stored = ""
        try:
            previous_hash = self._upsert_file(path, st, stored, outcome,
                                              mismatch=mismatch, checked=checked, actual=digest, kind=kind)
        except Exception as exc:
            self._remember_unsaved(path, outcome, exc)
            return None, "failed"

        if secrets.is_integrity_watched(str(path)):
            if previous_hash and previous_hash != digest:
                change = IntegrityChange(str(path), previous_hash, digest)
            elif previous_hash is None and str(path) in self._watched_new:
                change = IntegrityChange(str(path), "", digest)  # created since last run
            else:
                change = None  # unchanged, or the very first scan (the baseline)
            if change is not None:
                with self._integrity_lock:
                    self.integrity_changes.append(change)

        status = outcome.status.value if outcome else ScanStatus.PENDING.value
        symbol = _STATUS_SYMBOLS.get(status, "?")
        if outcome is not None and outcome.status == ScanStatus.ALLOWED:
            symbol = f"{symbol} [dim](allowed by you)[/dim]"
        said = status
        if status == ScanStatus.ERROR.value and self._kept_on_error(path):
            said = f"{status}; [bold red]its earlier hit stands[/bold red]"
        shown_hash = f"{stored[:16]}…" if stored else f"{'hash not kept':<17}"
        print(f"{symbol} {shown(path.name):.<50} {shown_hash} {said}")
        return digest, status

    # ------------------------------------------------------------------
    # Every file: clamscan, in batches
    # ------------------------------------------------------------------

    def _queue(self, item: _Queued) -> None:
        pool = self._clamscan_pool()
        # The full list is swapped for a fresh one under the lock, so nothing
        # is ever added to a batch already handed over.
        with self._queue_lock:
            self._queued.append(item)
            self._queued_bytes += _scan_cost(item.st.st_size)
            full = (len(self._queued) >= pool.batch_files
                    or self._queued_bytes >= _CLAMSCAN_BATCH_BYTES)
            batch = self._queued if full else None
            if batch is not None:
                self._queued, self._queued_bytes = [], 0
        if batch is not None:
            # A worker waiting for room in the clamscan queue uses no CPU, so
            # it stops counting against the CPU budget while it waits:
            # otherwise workers stuck here would hold the budget and keep the
            # very clamscans they wait on from starting.
            counted = getattr(self._worker_state, "busy", False)
            if counted:
                with self._busy_lock:
                    self._busy_workers -= 1
            try:
                pool.submit(batch)
            finally:
                if counted:
                    with self._busy_lock:
                        self._busy_workers += 1

    def scan_queued(self) -> None:
        """Scan every queued file and wait until all of them are done.
        Safe to call with nothing queued."""
        with self._queue_lock:
            batch, self._queued = self._queued, []
            self._queued_bytes = 0
        if batch:
            self._clamscan_pool().submit(batch)
        if self._clamscans is not None:
            self._clamscans.wait()

    def _clamscan_pool(self) -> _ClamscanPool:
        with self._queue_lock:
            if self._clamscans is None:
                measure = getattr(self.clamd, "memory_in_use", None)
                in_use = measure() if measure is not None else None
                per_copy = int((in_use or _CLAMSCAN_FALLBACK_MEMORY) * _CLAMSCAN_MEMORY_MARGIN)
                if self.config.max_clamscans > 0:
                    limit, why = self.config.max_clamscans, "max_clamscans in config"
                else:
                    limit = max(1, min(_CLAMSCAN_AUTO_MAX, self.cpu_budget()))
                    why = f"auto: cpu_share {self.config.cpu_share}%, up to {_CLAMSCAN_AUTO_MAX}"
                percent = self.config.clamscan_memory_percent
                self._clamscans = _ClamscanPool(limit, per_copy, self._clamscan_batch, percent,
                                                cpu_allows=self._cpu_allows_clamscan,
                                                workers=self.workers, on_failed=self._batch_failed)
                self._note_memory_limit()
                budget = _memory_budget_text(percent, memory_available(), memgroup.group_limit())
                if self._clamscan_usable():
                    print(f"[dim]clamscan: up to {limit} at once ({shown(why)}), each needing about "
                          f"{human_size(per_copy)}{budget}; more start only while CPU and memory "
                          f"allow[/dim]")
                    pool = self._clamscans
                    if pool.batch_files < _CLAMSCAN_BATCH and pool.open_limit:
                        print(f"[dim]clamscan: {pool.batch_files} files to a batch, as many as the "
                              f"open-file limit ({pool.open_limit}) allows. Each batch loads the "
                              f"signatures again, so a higher limit (ulimit -n) scans faster.[/dim]")
            return self._clamscans

    def _clamscan_batch(self, batch: list[_Queued], running: int = 1) -> None:
        to_read = sum(_scan_cost(item.st.st_size) for item in batch)  # named in the log, if it runs long
        alongside = f", {running} clamscans running" if running > 1 else ""
        files = f"{len(batch)} file{'' if len(batch) == 1 else 's'}"
        print(f"[dim]clamscan: scanning a batch of {files} ({human_size(to_read)}){alongside}[/dim]")
        advance = self._advance
        by_fd = {item.fd_was: item for item in batch}
        recorded: set[int] = set()

        def record(fd: int, outcome: ScanOutcome) -> None:
            """Record, print and count one file -- as soon as clamscan is done
            with it, not when the whole batch is."""
            item = by_fd.get(fd)
            if item is None or fd in recorded:
                return
            recorded.add(fd)
            status = ScanStatus.ERROR.value
            with self._queue_lock:
                now = self._rehashed.pop(fd, None)
            if now is not None:
                # Changed between being hashed and being scanned: recorded
                # with the hash of what clamscan read. Its size and times
                # are from before, so the next run scans it again.
                item.digest = now
            if outcome.status == ScanStatus.CLEAN and not self.clamscan_debug:
                before = self._cut_short_before(item.path, item.digest)
                if before is not None:
                    outcome = ScanOutcome(ScanStatus.INCOMPLETE, before)
            if item.split is not None:
                outcome = not_all_scanned(outcome, item.split)
            if outcome.status == ScanStatus.ERROR and _CRASHED in outcome.raw:
                print(f"[yellow]! clamscan crashed while scanning {shown(item.path.name)}: recorded as an "
                      f"error (it's scanned again next run), and the rest of its batch was scanned "
                      f"again without it.[/yellow]")
            try:
                status = self._finish(item.path, item.st, item.digest, outcome, item.real_path or None,
                                      item.mismatch, checked=True, kind=item.kind)[1]
            except Exception as exc:  # one file failing to record must not drop the rest
                log.exception("could not record the clamscan result for %s", item.path)
                # Said, and listed at the end: its row still holds the last
                # verdict, which may be "clean" for other content.
                self._remember_unsaved(item.path, outcome, exc)
            item.recorded = True
            if advance is not None:
                advance(status)

        try:
            outcomes = self._clamscan_outcomes(batch, to_read, record)
        except Exception as exc:  # every file still gets a result, and is counted
            log.exception("clamscan batch failed")
            outcomes = {}
            failed = ScanOutcome(ScanStatus.ERROR, f"clamscan: {exc}")
            for item in batch:
                outcomes[item.fd_was] = failed
        finally:
            _close_queued(batch)
        for item in batch:  # any not reported as it went (no clamscan to run, or it failed)
            record(item.fd_was, outcomes.get(item.fd_was, ScanOutcome(ScanStatus.ERROR, "clamscan: no result")))

    def _clamscan_outcomes(self, batch: list[_Queued], total: int,
                           on_result=None) -> dict[int, ScanOutcome]:
        def not_scanned(why: str) -> dict[int, ScanOutcome]:
            with self._queue_lock:
                first = why not in self._warned_clamscan
                self._warned_clamscan.add(why)
            if first:
                print(f"[yellow]! Files can't be scanned: {shown(why)}. They are recorded as "
                      f"not fully scanned, never as clean.[/yellow]")
            return {item.fd: ScanOutcome(ScanStatus.INCOMPLETE, f"{NOT_SCANNED_PREFIX}{why}") for item in batch}

        if not _clamscan_found():
            return not_scanned("the 'clamscan' command isn't installed (it comes with ClamAV)")
        try:
            clamscan_user()
        except LookupError as exc:
            return not_scanned(f"Ensign won't run clamscan as root, and there is {exc}")
        names = ", ".join(str(item.path) for item in batch[:3]) + (", …" if len(batch) > 3 else "")
        label = (f"clamscan of {len(batch)} file{'' if len(batch) == 1 else 's'} "
                 f"({human_size(total)}): {names}")
        return self.run_clamscan([item.fd for item in batch], label, on_result,
                                 digests={item.fd: item.digest for item in batch},
                                 rehashed=self._rehashed)

    def run_clamscan(self, fds: list[int], label: str, on_result=None,
                     digests: dict[int, str] | None = None,
                     in_memory: bool = False,
                     rehashed: dict[int, str] | None = None) -> dict[int, ScanOutcome]:
        """Scan open files with clamscan (clamd.scan_fds_with_clamscan), its
        limits lifted or raised: the one way any part of Ensign gets a
        verdict. With clamscan_debug (--clamscan-debug), a file ClamAV
        stopped short on while saying "OK" comes back not fully scanned.
        prepare_clamd() must have run.

        clamscan doesn't read the descriptor it's given: it turns
        /proc/self/fd/N back into the file's path and opens that, so a file
        swapped in at that path in between would be scanned instead. So each
        file is handed over through memory: copied by the kernel into an
        in-memory file (clamd.memory_copy) only clamscan's user can read,
        and if `digests` has the hash Ensign worked out for it, the copy is
        hashed too. A copy that doesn't match was changed in between: it's
        scanned as it is, and its own hash goes in `rehashed`, so the
        verdict is recorded with the hash of the bytes it's about (the file
        is scanned again next run anyway: it changed). A copy that can't
        be hashed isn't scanned, and comes back as an error. Copies go in groups,
        as much as free memory allows (clamd.handover_room), one clamscan
        run each; a large file goes alone, with all the room there is. A
        file larger than free memory allows right now is read by path, and
        the run says so. `in_memory`: the fds already are in-memory files
        (the sweep's slices, a report's sample), scanned as they are."""
        run_as = clamscan_user()
        limits = self.limits or DEFAULT_LIMITS
        results: dict[int, ScanOutcome] = {}

        def report(fd: int, outcome: ScanOutcome) -> None:
            results[fd] = outcome
            if on_result is not None:
                on_result(fd, outcome)

        def scan(group: list[int], what: str, yours=None) -> None:
            got = scan_fds_with_clamscan(
                group, limits, run_as, max_scantime_ms=_CLAMSCAN_MAX_SCANTIME_MS, label=what,
                on_result=lambda fd, outcome: report(yours[fd] if yours else fd, outcome),
                debug=self.clamscan_debug)
            for fd in group:   # any it returned without passing on
                mine = yours[fd] if yours else fd
                if mine not in results:
                    report(mine, got.get(fd, ScanOutcome(ScanStatus.ERROR, "clamscan: no result")))

        if in_memory:
            scan(list(fds), label)
            return results
        pending, by_path = list(fds), []
        while pending:
            room, alone = handover_room()
            copies: dict[int, int] = {}   # in-memory copy -> your file's fd
            used = 0
            try:
                for fd in list(pending):
                    try:
                        size = os.fstat(fd).st_size
                    except OSError as exc:
                        pending.remove(fd)
                        report(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand it over ({exc})"))
                        continue
                    if copies and used + size > room:
                        break
                    pending.remove(fd)
                    if size > alone:
                        by_path.append(fd)
                        continue
                    try:
                        copy = memory_copy(fd, 0, size, run_as)
                    except OSError as exc:
                        report(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand it over ({exc})"))
                        continue
                    if digests and fd in digests:
                        try:
                            now = sha256_fd(copy)
                        except OSError as exc:
                            os.close(copy)
                            report(fd, ScanOutcome(ScanStatus.ERROR,
                                                   f"clamscan: couldn't hash the copy handed over ({exc})"))
                            continue
                        if now != digests[fd] and rehashed is not None:
                            rehashed[fd] = now
                    copies[copy] = fd
                    used += size
                if copies:
                    scan(list(copies), label, copies)
            finally:
                for copy in copies:
                    os.close(copy)
        if by_path:
            with self._queue_lock:
                first = not self._warned_by_path
                self._warned_by_path = True
            if first:
                print("[yellow]! Some files are larger than free memory allows handing to clamscan "
                      "through memory, so clamscan reads them by their path. A file swapped in at "
                      "that path in the moment between clamscan finding it and opening it would be "
                      "scanned instead. Freeing memory closes that gap.[/yellow]")
            scan(by_path, label)
        return results

    # ------------------------------------------------------------------
    # The sweep: files too large for ClamAV, in slices
    # ------------------------------------------------------------------

    def prepare_big_rules(self, by_hand: bool = False) -> bigrules.Status:
        """Bring the YARA rules for the sweep's blind spots up to date with
        ClamAV's databases (rebuilding them if freshclam changed them). The
        caller prints the status, at the top of the run. The rules are only
        compiled and self-tested here for --update-rules (`by_hand`); for a
        run, that waits until the sweep has a file for them (_load_big_rules),
        so a run with nothing to sweep doesn't pay seconds and hundreds of MB
        for it. Needs only clamd's config (for its DatabaseDirectory)."""
        engine = yaraengine.find()
        status = bigrules.update(self.config.data_dir, self._rules_db_dir(), engine,
                                 by_hand=by_hand, load=by_hand)
        self.big_rules = status.loaded
        # The sweep builds its own rules from ClamAV's databases when a file
        # needs them (_load_big_rules), whatever the copy on disk holds.
        self._big_rules_available = engine is not None
        return status

    def _rules_db_dir(self) -> Path:
        """ClamAV's database folder, as clamd's config names it. Asked once
        per run: triage and reports ask for each file, and reading the
        limits again would repeat any notice about them."""
        if self._db_dir is None:
            limits = self.limits or self._read_limits()
            self._db_dir = Path(limits.database_dir or bigrules.DEFAULT_DATABASE_DIR)
        return self._db_dir

    def _load_big_rules(self) -> None:
        """Build, compile and self-test the rules, the first time a file
        needs them: from ClamAV's databases, never from the copy in your
        data folder (bigrules.fresh). A failure is printed here, at the
        sweep: the sweep goes on with the slices only."""
        if self.big_rules is not None or not self._big_rules_available:
            return
        engine = yaraengine.find()
        if engine is None:
            self._big_rules_available = False
            return
        print("[dim]Building the YARA rules for the sweep from ClamAV's databases…[/dim]")
        started = time.monotonic()
        try:
            self.big_rules = bigrules.fresh(self._rules_db_dir(), engine)
        except Exception as exc:   # any failure: no YARA pass, said in red
            self._big_rules_available = False
            print(f"[bold red]✗ The YARA rules for files too large for ClamAV couldn't be built "
                  f"({shown(str(exc) or type(exc).__name__)}). Those files get the slices only "
                  f"this run, and stay not fully scanned; a hit the YARA pass found before "
                  f"stands.[/bold red]")
            return
        previous = sum(bigrules.read_state(self.config.data_dir).get("counts", {}).values())
        if previous and self.big_rules.count < previous // 2:
            print(f"[bold red]! The YARA rules came to {self.big_rules.count} signatures, less than "
                  f"half the {previous} of the last build. ClamAV's databases may be damaged, or "
                  f"ClamAV dropped them. They're used as they are.[/bold red]")
        print(f"[dim]YARA rules built: {self.big_rules.count} signatures, in "
              f"{time.monotonic() - started:.1f} s[/dim]")

    def _load_hash_sigs(self) -> None:
        """ClamAV's hash signatures that can match a file too large for it.
        A failure is printed, and the sweep goes on without them."""
        try:
            self._hash_sigs = hashsigs.load(self._rules_db_dir())
            with contextlib.suppress(OSError):   # the cache older versions kept, never read
                (bigrules.rules_dir(self.config.data_dir) / hashsigs.OLD_CACHE_NAME).unlink()
        except (OSError, ValueError) as exc:
            self._hash_sigs = None
            print(f"[yellow]! ClamAV's hash signatures couldn't be read ({shown(str(exc))}); "
                  f"the sweep goes on without them.[/yellow]")
            return
        n = self._hash_sigs.count
        print(f"[dim]ClamAV hash signatures that can match files this large: {n}[/dim]")

    def sweep_huge(self, roots: list[str] | None = None) -> int:
        """Sweep files ClamAV refused as too large (over ~2 GiB), within
        `roots` (None: everywhere), that haven't been swept since they last
        changed. Returns how many were swept.

        Also re-swept: files the sweep already judged ("sweep:" hits, allowed
        or not, and "swept:" misses) once the signatures have moved on by
        resweep_after_signature_updates or resweep_after_days have passed,
        whichever comes first, so a fixed false positive or a new signature
        applies to them too.

        Each file is read in overlapping slices, and each slice goes to
        clamscan like an ordinary file -- through an in-memory file (memfd)
        the kernel copies the bytes into, never a copy on disk. A signature
        match in any slice flags the whole file as infected ("sweep: ...").
        ClamAV's whole-file hash signatures are checked against the file's
        own hashes (hashsigs.py). What the sweep can't see -- inside
        compressed archives, file-structure checks -- it can't vouch for, so a
        sweep that finds nothing leaves the file "not fully scanned"
        ("swept: ..."), never clean. Heuristic hits (Heuristics.*) on a slice
        are noted, not flagged: a slice isn't a real file, and structure
        heuristics misfire on fragments.
        """
        self.prepare_clamd()
        self._sig_version = self.clamd.signature_version()
        unswept = and_(
            FileRecord.scan_status == ScanStatus.INCOMPLETE.value,
            FileRecord.threat_name == f"{LIMITS_EXCEEDED_PREFIX}.MaxFileSize",
            FileRecord.scan_result.like("clamscan:%"),  # ClamAV's own refusal, not yet swept
        )
        if (self.big_rules is not None or self._big_rules_available) and yarachild.why_not_possible() is None:
            # Swept before the YARA rules were there, or by a YARA pass that
            # didn't finish (before 0.12.1 it gave up after an hour): once
            # more, with them. Not where the YARA pass can't run at all (no
            # Landlock): that would sweep every large file again each run,
            # for nothing.
            unswept = or_(unswept, and_(FileRecord.scan_result.like(f"{SWEPT_PREFIX}%"),
                                        ~FileRecord.scan_result.like(f"%{SWEPT_YARA_MARK}%")))
        criteria = [unswept]
        stale_if = []
        versions = self.config.resweep_after_signature_updates
        if versions > 0 and self._sig_version is not None:
            stale_if += [FileRecord.sig_version.is_(None),
                         FileRecord.sig_version <= self._sig_version - versions,
                         FileRecord.sig_version > self._sig_version]
        days = self.config.resweep_after_days
        if days > 0:
            stale_if += [FileRecord.last_scanned.is_(None),
                         FileRecord.last_scanned < utcnow() - timedelta(days=days)]
        if stale_if:
            judged = or_(FileRecord.scan_result.like(f"{SWEEP_HIT_PREFIX}%"),
                         FileRecord.scan_result.like(f"{SWEPT_PREFIX}%"))
            criteria = [or_(unswept, and_(judged, or_(*stale_if)))]
        if roots:
            criteria.append(or_(*[c for r in roots for c in (
                FileRecord.filepath == str(r).rstrip("/"), path_under(FileRecord.filepath, str(r)))]))
        with Session(self.engine) as session:
            rows = session.query(FileRecord.filepath, FileRecord.file_hash, FileRecord.file_size,
                                 FileRecord.mtime_ns, FileRecord.ctime_ns).filter(*criteria).all()
        print(f"\nSweeping {len(rows)} file(s) too large for ClamAV…")
        if not rows:
            return 0
        total = sum(r[2] or 0 for r in rows)
        # A rough guess from measured speeds: slices and the YARA pass each
        # read about 200-250 MB/s on a desktop, one after the other.
        minutes = max(1, round(total / (110 * 10**6) / 60))
        again = []
        if self.config.resweep_after_days > 0:
            again.append(f"every {self.config.resweep_after_days} days")
        if self.config.resweep_after_signature_updates > 0:
            again.append(f"{self.config.resweep_after_signature_updates} signature updates")
        recheck = f", and a re-check after {' or '.join(again)}" if again else ""
        print(f"[dim]{human_size(total)} to read: roughly {minutes} min, more on a slow disk. "
              f"Later runs sweep only new or changed files{recheck}. To turn the sweep off: "
              f"sweep_huge_files = false in your config.[/dim]")
        slice_size = _SWEEP_SLICE_MAX
        overlap = min(_SWEEP_OVERLAP_MAX, slice_size // 4)
        # Slices to a clamscan run: each is held in memory until the run is
        # done, beside clamscan's own copy of the signatures, so as many as
        # free memory allows after the reserve, up to _SWEEP_SLICES_PER_RUN.
        self._note_memory_limit()
        mem = memory_available()
        room = 1
        if mem is not None:
            free, total = mem
            reserve = max(_MEMORY_RESERVE_MIN, int(total * _MEMORY_RESERVE_FRACTION))
            room = max(1, (free - reserve - _CLAMSCAN_FALLBACK_MEMORY) // slice_size)
        in_flight = max(1, min(_SWEEP_SLICES_PER_RUN, room))
        swept = 0
        self._load_big_rules()
        self._load_hash_sigs()
        self._yara_blocked = yarachild.why_not_possible() if self.big_rules is not None else None
        self._yara_worker = (yarachild.Worker(self.big_rules.compiled, self.big_rules.names,
                                              yarachild.allowance(self.config.yara_memory_percent))
                             if self.big_rules is not None and self._yara_blocked is None else None)
        if self._yara_blocked:
            print(f"[yellow]YARA pass {self._yara_blocked}. The files swept this run say so, "
                  f"and stay not fully scanned.[/yellow]")
        try:
            for filepath, digest, size, mtime_ns, ctime_ns in rows:
                try:
                    if self._sweep_one(Path(filepath), digest, size, mtime_ns, ctime_ns,
                                       slice_size, overlap, in_flight):
                        swept += 1
                except Exception as exc:   # one file's failure ends neither the sweep nor the run
                    log.exception("sweeping %s failed", filepath)
                    reason = f"{type(exc).__name__}: {exc}"
                    print(f"[yellow]~ {shown(Path(filepath).name)}: the sweep of this file failed "
                          f"({shown(reason)}). The rest of the sweep goes on; the log file has the "
                          f"details.[/yellow]")
        finally:
            if self._yara_worker is not None:
                self._yara_worker.close(kill=True)
                self._yara_worker = None
        return swept

    def _sweep_one(self, path: Path, digest: str, size: int, mtime_ns: int, ctime_ns: int,
                   slice_size: int, overlap: int, in_flight: int) -> bool:
        try:
            fd, st = open_for_scan(path)
        except (OSError, NotScannable) as exc:
            print(f"[yellow]~ {shown(path.name)}: couldn't open it to sweep ({shown(exc)}); skipped[/yellow]")
            return False
        try:
            if (st.st_size, st.st_mtime_ns, st.st_ctime_ns) != (size, mtime_ns, ctime_ns):
                # Changed since it was hashed: the next scan picks it up.
                print(f"[dim]~ {shown(path.name)} changed since it was scanned; "
                      f"it will be swept after the next scan[/dim]")
                return False
            ranges = _sweep_slices(st.st_size, slice_size, overlap)
            print(f"[dim]→ sweeping {shown(path.name)} ({human_size(st.st_size)}) "
                  f"in {len(ranges)} slices[/dim]")
            found: list[tuple[str, int, int]] = []    # (signature, start, end)
            notes: list[str] = []                     # heuristic hits, errors
            failed: list[str] = []                    # slices that couldn't be swept
            def judge(start: int, end: int, outcome: ScanOutcome) -> None:
                if outcome.status == ScanStatus.INFECTED:
                    for name, _engine in outcome.signatures:
                        if name.startswith(_HEURISTIC_PREFIX):
                            notes.append(f"{name} in bytes {start}-{end} (heuristic, not counted)")
                        else:
                            found.append((name, start, end))
                elif outcome.status in (ScanStatus.ERROR, ScanStatus.INCOMPLETE):
                    # Not swept whole: it can't clear an earlier hit either.
                    notes.append(f"bytes {start}-{end} couldn't be swept ({outcome.raw[-80:]})")
                    failed.append(f"bytes {start}-{end}")

            def scan_slices(group: list[tuple[int, int]]) -> None:
                # Every slice, after a hit too: a signature you allowed must
                # not hide another one further on in the file. A group of
                # slices at a time, held in memory, in one clamscan run
                # (with its limits lifted or raised, like any file: clamd.py).
                copies: dict[int, tuple[int, int]] = {}
                try:
                    for start, end in group:
                        try:
                            copies[memory_copy(fd, start, end - start, run_as)] = (start, end)
                        except OSError as exc:
                            judge(start, end, ScanOutcome(ScanStatus.ERROR, f"couldn't read it: {exc}"))
                    if not copies:
                        return
                    outcomes = self.run_clamscan(
                        list(copies), f"clamscan of {len(copies)} slice(s) of {path}", in_memory=True)
                    for copy, (start, end) in copies.items():
                        judge(start, end, outcomes.get(copy, ScanOutcome(ScanStatus.ERROR, "no result")))
                finally:
                    for copy in copies:
                        os.close(copy)

            # The file's hashes, read in one pass beside the slices: SHA-256
            # always, to check the file against its record (it may have
            # changed while it was swept, or the record may not be its own),
            # plus any other hash ClamAV's hash signatures need.
            sigs = self._hash_sigs
            needed = (sigs.algorithms() if sigs is not None else set()) | {"sha256"}
            hashed: dict = {}

            def hash_file() -> None:
                try:
                    hashed.update(_file_hashes(fd, st.st_size, needed))
                except OSError as exc:
                    hashed["error"] = exc.strerror or str(exc)

            hasher = threading.Thread(target=hash_file, name="ensign-sweep-hash", daemon=True)
            hasher.start()
            run_as = clamscan_user()
            for i in range(0, len(ranges), in_flight):
                scan_slices(ranges[i:i + in_flight])
            hasher.join()
            hash_hits: list[tuple[str, str]] = []
            hash_checked = False
            if "error" in hashed:
                if sigs is not None and sigs.count:
                    notes.append(f"hash signatures couldn't be checked ({hashed['error']})")
                    failed.append("the hash check")
            elif sigs is not None:
                # With no signature that can match a file this large, none did.
                hash_hits, hash_checked = (sigs.match_all(hashed, st.st_size) if sigs.count else []), True
            yara_hits: list[tuple[str, int | None]] = []
            yara_note = None
            undecided = None   # the YARA pass ran, but couldn't decide these signatures
            if self._yara_worker is not None:   # after a hit too, for every signature
                yara_hits, yara_note = self._yara_one(fd, path, st.st_size)
                worker = self._yara_worker
                # Only a pass that finished leaves any (Worker.scan resets them):
                # said even when the other pass didn't finish.
                if worker.undecided:
                    undecided = yarachild.undecided_note(list(worker.undecided), worker.undecided_more)
                    print(f"[yellow]~ {shown(path.name)}: {shown(undecided)}. It stays not fully "
                          f"scanned for {'it' if len(worker.undecided) + worker.undecided_more == 1 else 'them'}"
                          f".[/yellow]")
            elif self._yara_blocked:
                yara_note = f"YARA pass {self._yara_blocked}"
            changed = changed_since_open(fd, st) or hashed.get("sha256", digest) != digest
        finally:
            os.close(fd)

        hits = _sweep_hits(found, hash_hits, yara_hits, st.st_size)
        if hits:
            # Every signature found, the slices' first. One found earlier by a
            # part of the sweep that didn't finish this time stands too.
            for pair, said in self._unfinished_hits(path, digest, failed, yara_note):
                if pair not in [h[0] for h in hits]:
                    hits.append((pair, said))
            (name, engine), said = hits[0]
            raw = f"{SWEEP_HIT_PREFIX}{name} FOUND {said}.{_SWEEP_WHOLE}"
            if len(hits) > 1:
                raw += " Also found: " + "; ".join(f"{n} {w}" for (n, _e), w in hits[1:]) + "."
            if self._yara_worker is not None and self._yara_worker.more:
                raw += f" YARA matched {self._yara_worker.more} more signature(s), not named here."
            if undecided:
                raw += f" {undecided}."
            self._finish(path, st, digest, ScanOutcome(
                ScanStatus.INFECTED, raw, name, engine, also=tuple(pair for pair, _w in hits[1:])))
            return True
        if changed:
            # Nothing found, but in content that isn't the record's: it
            # changed while it was swept, or the record's hash isn't this
            # file's. No verdict; the next run scans and sweeps it again.
            # (A hit above is kept: it was found in the file's own bytes.)
            with Session(self.engine) as session:
                session.query(FileRecord).filter(FileRecord.filepath == str(path)).update({
                    FileRecord.ctime_ns: None,   # unknown ctime: scanned again next run
                    FileRecord.last_error: "changed while it was swept",
                })
                session.commit()
            print(f"[yellow]~ {shown(path.name)} changed while it was swept (or doesn't match its "
                  f"record); no verdict this run, and the next run scans and sweeps it "
                  f"again[/yellow]")
            return False
        if self._earlier_hit_stands(path, failed, yara_note):
            return False
        if yara_note:
            notes.append(yara_note)
        if undecided:
            notes.insert(0, undecided)   # first, so the summary's cut at five never drops it
        if self.big_rules is not None and not yara_note:
            summary = (f"{SWEPT_PREFIX}nothing found in the raw bytes ({len(ranges)} slices) "
                       f"{SWEPT_YARA_MARK} ({self.big_rules.count} position-bound or long "
                       f"signature{'' if self.big_rules.count == 1 else 's'}); not a full scan")
        else:
            summary = f"{SWEPT_PREFIX}nothing found in the raw bytes ({len(ranges)} slices); not a full scan"
        if hash_checked:
            summary += f"; {SWEPT_HASH_MARK}"
        if notes:
            summary += ". Notes: " + "; ".join(notes[:5])
            if len(notes) > 5:
                summary += f" (and {len(notes) - 5} more)"
        # Still not fully scanned (also if an earlier sweep had flagged it and
        # newer signatures no longer match), stamped with the signatures used.
        with Session(self.engine) as session:
            session.query(FileRecord).filter(FileRecord.filepath == str(path)).update({
                FileRecord.scan_status: ScanStatus.INCOMPLETE.value,
                FileRecord.threat_name: f"{LIMITS_EXCEEDED_PREFIX}.MaxFileSize",
                FileRecord.threat_engine: None,
                FileRecord.last_error: None,
                FileRecord.scan_result: summary,
                FileRecord.sig_version: self._sig_version,
                FileRecord.last_scanned: utcnow(),
            })
            row = session.query(FileRecord.id).filter(FileRecord.filepath == str(path)).first()
            if row is not None:
                findings.clamav_found_nothing(session, row[0])
            session.commit()
        print(f"{_STATUS_SYMBOLS[ScanStatus.INCOMPLETE.value]} {shown(path.name):.<50} swept, nothing found")
        return True

    def _earlier_hit_stands(self, path: Path, failed: list[str], yara_note: str | None) -> bool:
        """A sweep that found nothing, but didn't finish the part that made
        an earlier hit, never clears it. For a ClamAV hit, that's the
        slices: if any failed, the hit stands and the next run sweeps the
        file again. For a hit by the YARA pass, it's the YARA pass: if it
        didn't finish, or there's none this run, the hit stands, and the
        next run tries again. (The YARA pass has no time limit, so one that
        didn't finish crashed: usually the file changed while it was read.)"""
        with Session(self.engine) as session:
            record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
            if record is None or record.scan_status not in (ScanStatus.INFECTED.value,
                                                            ScanStatus.ALLOWED.value):
                return False
            earlier = findings.signatures(session, [record])[record.id]
            reasons = []
            if any(engine == ENGINE_CLAMAV_YARA for _name, engine in earlier):
                if yara_note:
                    ended = "didn't run" if yara_note.startswith("YARA pass not run") else "didn't finish"
                    reasons.append(f"the YARA pass, which found it before, {ended}")
                elif self._yara_worker is None:
                    reasons.append("the YARA pass found it before, and there's no YARA pass this run")
            if failed and any(engine != ENGINE_CLAMAV_YARA for _name, engine in earlier):
                slices = [f for f in failed if f.startswith("bytes ")]
                if slices:
                    reasons.append(f"{len(slices)} slice{'s' if len(slices) != 1 else ''} couldn't be swept")
                if len(slices) < len(failed):
                    reasons.append("the hash signatures couldn't be checked")
            if not reasons:
                return False   # every part that found it before finished, and found nothing
            why = " and ".join(reasons)
            record.last_error = f"sweep didn't finish: {why}"
            session.commit()
        log.warning("sweep of %s didn't finish (%s); its earlier hit stands", path, why)
        print(f"[yellow]~ {shown(path.name)}: the sweep found nothing, but {shown(why)}. Its earlier hit "
              f"stands, and the next run sweeps it again.[/yellow]")
        return True

    def _yara_one(self, fd: int, path: Path, size: int) -> tuple[list[tuple[str, int | None]], str | None]:
        """The YARA pass on one file: ([(signature, offset of its first
        match)], first match first; a note if the pass couldn't finish). The child process
        gets the descriptor the sweep has open, so it checks the same file
        the sweep did, even if the path was swapped since, and a crash
        while reading it (see yarachild.py) can't end the run."""
        rules = self.big_rules
        buckets = ["any"]
        try:
            head = os.pread(fd, 64, 0)
            if head[:4] == b"\x7fELF":
                buckets.append("elf")
            elif head[:2] == b"MZ" and len(head) >= 64:
                pe_at = int.from_bytes(head[60:64], "little")
                if os.pread(fd, 4, pe_at) == b"PE\0\0":
                    buckets.append("pe")
        except OSError as exc:   # which rules apply can't be told: none are run, and that's said
            return [], f"YARA pass couldn't read the file's start ({exc.strerror or exc})"
        counts = rules.counts
        weak = [b + bigrules.WEAK for b in buckets if counts.get(b + bigrules.WEAK)]
        strong = sum(n for b, n in counts.items() if not b.endswith(bigrules.WEAK))
        print(f"[dim]→ YARA: {shown(path.name)} ({human_size(size)}), "
              f"{strong} signature{'' if strong == 1 else 's'} the slices can miss[/dim]")
        worker = self._yara_worker
        hits, notes = [], []
        more, undecided, undecided_more = 0, [], 0
        try:
            hits += worker.scan(fd, buckets, label=f"{path} ({human_size(size)})")
            more, undecided, undecided_more = worker.more, list(worker.undecided), worker.undecided_more
        except yarachild.NotRun as exc:
            return [], f"YARA pass {exc}"   # the weak pass couldn't run either
        except yarachild.ChildFailed as exc:
            notes.append(f"YARA pass didn't finish: {exc}")
        if weak:
            # A pass of their own, after the main one (bigrules.MIN_FIXED_RUN):
            # it can take far longer, or need more than the memory allowance,
            # and that never takes away what the main pass found.
            n = sum(counts[b] for b in weak)
            what = f"{n} signature{'' if n == 1 else 's'} with few known bytes in a row"
            print(f"[dim]→ YARA: {shown(path.name)}, {what} (a slower pass of their own)[/dim]")
            try:
                hits += worker.scan(fd, weak, label=f"{path} ({human_size(size)}, {what})")
                more += worker.more
                undecided += worker.undecided
                undecided_more += worker.undecided_more
            except yarachild.ChildFailed as exc:
                notes.append(f"YARA pass of the {what} didn't finish: {exc}")
        # The caller reads these from the worker (Worker.scan sets them for
        # one pass): here they're both passes'.
        worker.more, worker.undecided, worker.undecided_more = more, undecided, undecided_more
        hits = [(str(n), o) for n, o in hits if n != bigrules.SELFTEST_NAME]
        return sorted(hits, key=lambda h: (h[1] is None, h[1] or 0)), "; ".join(notes) or None

    def _unfinished_hits(self, path: Path, digest: str, failed: list[str],
                         yara_note: str | None) -> list[tuple[tuple[str, str], str]]:
        """Signatures an earlier sweep found in this same content, by a part
        of the sweep that didn't finish this time (slices or the hash check
        that failed; a YARA pass that didn't finish, or none this run):
        they aren't known to be gone, so they stand."""
        yara_unfinished = yara_note is not None or self._yara_worker is None
        if not failed and not yara_unfinished:
            return []
        with Session(self.engine) as session:
            record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
            if record is None or record.file_hash != digest or record.scan_status not in (
                    ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value):
                return []
            earlier = findings.signatures(session, [record])[record.id]
        said = "(found by an earlier sweep, in a part that didn't finish this time)"
        return [((name, engine), said) for name, engine in earlier
                if (engine == ENGINE_CLAMAV_YARA and yara_unfinished)
                or (engine != ENGINE_CLAMAV_YARA and failed)]

    def _batch_failed(self, batch: list[_Queued], exc: Exception) -> None:
        """A clamscan batch that raised: each file it gave no result is
        recorded as an error (scanned again next run), as record() does for
        a file clamscan gave none; if even that can't be saved, it's listed
        at the end of the run. Never left with its row's last verdict."""
        outcome = ScanOutcome(ScanStatus.ERROR, f"clamscan: the batch failed ({type(exc).__name__})")
        for item in batch:
            if item.recorded:
                continue
            item.recorded = True
            status = ScanStatus.ERROR.value
            try:
                status = self._finish(item.path, item.st, item.digest, outcome, item.real_path or None,
                                      item.mismatch, checked=True, kind=item.kind)[1]
            except Exception as db_exc:
                self._remember_unsaved(item.path, outcome, db_exc)
            if self._advance is not None:
                self._advance(status)

    def _remember_unsaved(self, path: Path, outcome: ScanOutcome | None, exc: Exception) -> None:
        """A result the database refused: say so now, keep it for the report."""
        status = outcome.status.value if outcome else "not scanned"
        threat = outcome.threat_name if outcome else None
        with self._unsaved_lock:
            self.unsaved.append(UnsavedResult(str(path), status, threat, str(exc)))
        log.error("result not saved for %s (%s): %s", path, status, exc)
        if status == ScanStatus.INFECTED.value:
            print(f"[bold red]! {shown(path.name)}: {shown(threat)} FOUND -- but the result "
                  f"couldn't be saved. It is listed at the end of this run.[/bold red]")
        else:
            print(f"[red]✗ Couldn't save the result for {shown(path.name)} ({shown(status)}): "
                  f"{shown(exc)}[/red]")

    def _unclassify(self) -> None:
        """With never_open_credentials off, nothing stays unscanned: a file
        recorded as CLASSIFIED (while it was on, or by a version before
        0.8.6) is sent to be scanned once, through the "ctime unknown ->
        rescan" rule. Otherwise an unchanged one would never be reopened."""
        # Read-only reports (--suggest-fixes, --verify-pacman) build a
        # Scanner without the run lock, so this can meet a scan holding the
        # database. Never let it stop a run: the next one tries again.
        try:
            with self.engine.begin() as conn:
                conn.exec_driver_sql("UPDATE files SET ctime_ns = NULL "
                                     "WHERE scan_status = 'classified' AND ctime_ns IS NOT NULL")
        except Exception as exc:   # said: they stay unscanned until a run can do it
            log.error("could not send classified files to be scanned: %s", exc)
            print(f"[yellow]! Files skipped earlier as credential files couldn't be sent to be "
                  f"scanned ({shown(exc)}): they stay unscanned this run. The next run tries again.[/yellow]")

    def _known_infected(self, path: Path) -> bool:
        """True if the database already has this file as INFECTED. Such a
        file is never skipped as a credential file, even if its name
        matches: a found infection must not quietly turn into "classified"."""
        with Session(self.engine) as session:
            status = session.query(FileRecord.scan_status).filter(
                FileRecord.filepath == str(path)
            ).scalar()
        return status == ScanStatus.INFECTED.value

    def _record_classified(
        self, path: Path, st: os.stat_result, reason: str
    ) -> tuple[str | None, str]:
        """Record a credential file without reading it. The hash is stored
        as "" (the column can't be NULL), and any hash an older version
        stored for it is overwritten."""
        outcome = ScanOutcome(ScanStatus.CLASSIFIED, reason)
        try:
            # Its header was just confirmed, so an old "doesn't start like
            # one" (from before it was fixed or replaced) no longer holds.
            self._upsert_file(path, st, "", outcome, mismatch=None, checked=True)
        except Exception as exc:
            self._remember_unsaved(path, outcome, exc)
            return None, "failed"
        status = ScanStatus.CLASSIFIED.value
        print(f"{_STATUS_SYMBOLS[status]} {shown(path.name):.<50} {'not read':<17} {shown(status)}")
        return "", status

    def _record_unreadable(
        self, path: Path, st: os.stat_result | None, exc: OSError
    ) -> tuple[str | None, str]:
        """Record a file Ensign couldn't stat, open or read as an ERROR
        (st=None: stat() itself failed).

        Its hash isn't known, so a stored one is kept (an integrity
        baseline survives a spell of being unreadable). The errors pass
        retries it on every run, and error_summary()/suggest_fixes() list it.
        """
        log.error("could not read %s: %s", path, exc)
        outcome = ScanOutcome(ScanStatus.ERROR, open_failed_result(exc))
        try:
            self._upsert_file(path, st, None, outcome)
        except Exception as db_exc:
            self._remember_unsaved(path, outcome, db_exc)
            return None, "failed"
        status = ScanStatus.ERROR.value
        reason = exc.strerror or type(exc).__name__
        kept = "; [bold red]its earlier hit stands[/bold red]" if self._kept_on_error(path) else ""
        print(f"{_STATUS_SYMBOLS[status]} {shown(path.name):.<50} {'not read':<17} {shown(status)} "
              f"({shown(reason)}){kept}")
        return None, status

    def _kept_on_error(self, path: Path) -> bool:
        with Session(self.engine) as session:
            row = session.query(FileRecord.last_error).filter(FileRecord.filepath == str(path)).first()
        return row is not None and row[0] is not None

    def _upsert_file(
        self, path: Path, st: os.stat_result | None, digest: str | None, outcome: ScanOutcome | None,
        mismatch: str | None = None, checked: bool = False, actual: str | None = None,
        kind: str | None = None,
    ) -> str | None:
        """Insert or update the file's row. Returns the hash the row held
        before this update, or None if the file wasn't in the database.

        digest=None means "not known this time": a stored hash is kept,
        and a new row gets "" (the column can't be NULL). st=None means the
        file couldn't be stat'ed: a stored size and times are kept, and a
        new row has none (so the next walk doesn't take it as unchanged).

        outcome=None means "hashed, not scanned" (--no-scan). If the hash
        differs from the stored one, the stored verdict was for other
        content, so it is cleared and the file goes back to "pending":
        otherwise the new size and times would sit beside the old "clean",
        and every later scan would take the file for unchanged and checked.
        A credential file has no stored hash to compare (digest ""), so for
        it a changed size, mtime or ctime counts as changed content.

        actual: the hash worked out in memory, when `digest` is "" because
        a credential file's hash isn't kept (_finish). Used to tell whether
        the content changed.

        A flagged file (infected or allowed) whose check ends in an error
        keeps its verdict while its content is unchanged (or couldn't be
        read to tell): "couldn't check" never counts as "found nothing".
        The error is kept beside it in last_error, and the next run checks
        it again."""
        actual = actual if actual is not None else digest
        with Session(self.engine) as session:
            try:
                record = session.query(FileRecord).filter(
                    FileRecord.filepath == str(path)
                ).first()
                previous_hash = record.file_hash if record is not None else None
                previous_stat = ((record.file_size, record.mtime_ns, record.ctime_ns)
                                 if record is not None else None)
                # When Ensign first saw the content before this save; a record
                # from before content_since existed starts from its stored time.
                previous_since = (None if record is None else record.content_since_ns
                                  if record.content_since_ns is not None else record.mtime_ns)
                created = record is None
                previous_status = record.scan_status if record is not None else None
                previous_threat = ((record.threat_name, record.threat_engine)
                                   if record is not None else (None, None))
                if record is None:
                    record = FileRecord(filepath=str(path), filename=path.name, file_hash=digest or "")
                    session.add(record)
                if digest is not None:
                    record.file_hash = digest
                if st is not None:
                    record.file_size = st.st_size
                    record.mtime_ns = st.st_mtime_ns
                    record.ctime_ns = st.st_ctime_ns
                if checked:   # see _finish
                    record.format_mismatch = mismatch
                    record.file_kind = kind   # None when the bytes couldn't be read: unknown
                keep = (outcome is not None and outcome.status == ScanStatus.ERROR
                        and previous_hash is not None
                        and record.scan_status in (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value)
                        and (actual is None or actual == previous_hash))
                if keep:
                    record.file_hash = previous_hash   # never the "" of a credential file
                    if actual is None and previous_stat is not None:
                        # Not read: keep the size and times the verdict was
                        # for, so a change since is still seen as one (an
                        # allowed file isn't checked again every run).
                        record.file_size, record.mtime_ns, record.ctime_ns = previous_stat
                    record.last_error = outcome.raw
                    log.warning("could not check %s again (%s); its earlier verdict stands",
                                path, outcome.raw)
                elif outcome is not None:
                    record.last_error = None
                    record.scan_status = outcome.status.value
                    record.scan_result = outcome.raw
                    record.threat_name = outcome.threat_name
                    # NULL for ClamAV, as on every record from before 0.10.0.
                    record.threat_engine = (None if outcome.engine == ENGINE_CLAMAV
                                            or outcome.threat_name is None else outcome.engine)
                    record.last_scanned = utcnow()
                    if outcome.status in (ScanStatus.CLEAN, ScanStatus.INFECTED, ScanStatus.ALLOWED):
                        record.sig_version = self._sig_version
                    hit = findings.has_signatures(outcome)
                    if hit:
                        session.flush()   # a new record needs its id for its findings
                    if self._has_findings(record.id):
                        if previous_hash is not None and actual is not None and actual != previous_hash:
                            # Its findings were about other content, whatever this
                            # scan says (an error leaves no finding to replace them).
                            findings.content_changed(session, record.id)
                        findings.record_outcome(session, record, outcome, self._allowed())
                    elif hit:
                        findings.record_outcome(session, record, outcome, self._allowed())
                    if hit:
                        self._has_findings(record.id)   # loads the set, if not yet
                        self._finding_ids.add(record.id)
                elif previous_hash is not None and digest is not None and (
                        digest != previous_hash
                        or (not digest and previous_stat
                            != (st.st_size, st.st_mtime_ns, st.st_ctime_ns))):
                    record.scan_status = ScanStatus.PENDING.value
                    record.scan_result = None
                    record.threat_name = None
                    record.threat_engine = None
                    record.last_error = None
                    record.sig_version = None
                    record.last_scanned = None
                    if self._has_findings(record.id):
                        findings.content_changed(session, record.id)
                if (outcome is not None and outcome.status == ScanStatus.ERROR and digest
                        and stopped_by_sandbox(outcome.raw)):
                    from . import evidence
                    session.flush()   # a new record needs its id
                    evidence.record_sandbox_stop(session, record.id, digest)
                # When Ensign first saw this content: kept while the content is
                # the same (renewing the time doesn't renew a long rest); else
                # the file's time, never later than now.
                now_ns = time.time_ns()
                content_changed = bool(previous_hash and record.file_hash and record.file_hash != previous_hash)
                if created or content_changed or previous_since is None:
                    stamp = record.mtime_ns if record.mtime_ns is not None else now_ns
                    record.content_since_ns = min(stamp, now_ns)
                else:
                    record.content_since_ns = previous_since
                # In the same transaction: a verdict isn't saved without its history.
                threat = ((record.threat_name, record.threat_engine) if record.threat_name
                          else previous_threat)
                history.observe(session, str(path), created=created, status_before=previous_status,
                                status_after=record.scan_status, hash_before=previous_hash,
                                hash_after=record.file_hash, signature=threat[0], engine=threat[1])
                if not created:
                    history.dormant(session, str(path), content_since_ns=previous_since,
                                    hash_before=previous_hash, hash_after=record.file_hash,
                                    days=self.config.dormant_after_days or history.DORMANT_DAYS,
                                    now_ns=now_ns)
                    pkgcheck.queue(session, str(path), hash_before=previous_hash,
                                   hash_after=record.file_hash)
                elif self._known_target:
                    pkgcheck.queue_new(session, str(path), hash_after=record.file_hash)
                session.commit()
            except Exception:
                session.rollback()
                raise
        return previous_hash

    def purge_missing(self) -> int:
        """
        Delete records whose files no longer exist on disk.

        Temp files that vanished between scans otherwise sit in the DB
        forever — often with ERROR status — and pollute every report
        and rescan pass. Returns the number of records removed.
        """
        with Session(self.engine) as session:
            paths = [row[0] for row in session.query(FileRecord.filepath)]
        # Only a file that's really gone loses its record: one in a folder that
        # can't be entered may still be there, flagged.
        missing, unreachable = [], Counter()
        for p in paths:
            try:
                os.lstat(p)
            except (FileNotFoundError, NotADirectoryError):
                missing.append(p)
            except OSError as exc:
                unreachable[exc.strerror or type(exc).__name__] += 1
        for why, count in sorted(unreachable.items()):
            print(f"[yellow]! Kept {count} record(s) whose files can't be reached ({shown(why)}): they may "
                  f"still be there.[/yellow]")
        if not missing:
            print("No missing files to purge.")
            return 0
        with Session(self.engine) as session:
            try:
                for chunk_start in range(0, len(missing), 500):
                    chunk = missing[chunk_start:chunk_start + 500]
                    found = session.query(FileRecord.id, FileRecord.filepath, FileRecord.file_hash,
                                          FileRecord.scan_status, FileRecord.threat_name,
                                          FileRecord.threat_engine).filter(
                        FileRecord.filepath.in_(chunk)).all()
                    ids = [row[0] for row in found]
                    # A file that was ever flagged keeps its history, and a "gone" line.
                    history.purged(session, [tuple(row[1:]) for row in found])
                    # Their findings and evidence go with them, now: SQLite can
                    # give a deleted record's id to the next new file.
                    findings.forget(session, ids)
                    session.query(FileRecord).filter(
                        FileRecord.filepath.in_(chunk)
                    ).delete(synchronize_session=False)
                session.commit()
            except Exception as exc:
                session.rollback()
                log.error("purge_missing failed: %s", exc)
                raise
        print(f"Purged {len(missing)} records for files that no longer exist.")
        return len(missing)

    # ------------------------------------------------------------------
    # Rescans — one generic helper instead of three near-copies
    # ------------------------------------------------------------------

    def rescan_infected(self) -> None:
        self._rescan("infected", FileRecord.scan_status == ScanStatus.INFECTED.value, _not_from_sweep())

    def rescan_errors(self) -> None:
        self._rescan("errored", FileRecord.scan_status == ScanStatus.ERROR.value)

    def rescan_stale(self, days: int | None = None) -> None:
        days = days if days is not None else self.config.rescan_after_days
        try:
            cutoff = utcnow() - timedelta(days=days)
        except OverflowError:
            # Longer than a date can hold (rescan_after_days = 1000000, say):
            # nothing is that old, so nothing is stale. Not a crash at the end
            # of a scan.
            print(f"\nNo stale files: nothing was scanned more than {days} days ago.")
            return
        self._rescan(
            f"stale (>{days} days)",
            (FileRecord.last_scanned < cutoff) | (FileRecord.last_scanned.is_(None)),
            _not_from_sweep(),
        )

    def _rescan(self, label: str, *criteria) -> None:
        # Fetch plain path strings, not ORM objects — detached instances
        # outliving their session is a bug waiting to happen.
        with Session(self.engine) as session:
            paths = [row[0] for row in session.query(FileRecord.filepath).filter(*criteria)]
        print(f"\nRescanning {len(paths)} {label} files…")
        if not paths:
            return
        self.prepare_clamd()
        # Stamp these verdicts with the database that actually produced them.
        self._sig_version = self.clamd.signature_version()
        self._process_all(paths, True, f"Rescan Progress ({label})")

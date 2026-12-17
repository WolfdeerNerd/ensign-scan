"""Triage: everything Ensign knows about one file, worked out fresh.

`ensign-scan triage PATH` answers "what is this file, and how sure is
Ensign?" for any file it has a record of. Nothing is stored: each run
checks the file again, so the answer is about the file as it is now.

The answer keeps separate questions apart, because folding them into one
verdict would claim more than Ensign knows (docs/Large_Files_Research.md):

- coverage: how much of the file was checked. Scanned whole, swept
  (partial: a file too large for ClamAV), not fully scanned, or not
  scanned. Only a whole scan can make a file clean.
- detection: what flagged it, if anything, and what the name means.
- origin: what the package manager and Steam say about this exact
  content. It shows where a file came from, not that it's safe.
- assessment: a short conclusion, with its reasons spelled out. Ensign
  never decides for you; it says what the evidence points to.

The same Result feeds the screen and --json (to_dict()), so the two can't
disagree. Reports and the agent instructions build on it.
"""
from __future__ import annotations

import logging
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rich import print
from sqlalchemy.orm import Session

from .fsutil import (NotScannable, changed_since_open, human_size, open_for_scan, print_unwrapped, sha256_fd,
                     shell_quote, shown)
from .models import FileRecord, ScanStatus

log = logging.getLogger(__name__)

# The JSON's shape. Bump the number when a field changes meaning or goes
# away; adding a field doesn't need it.
SCHEMA = "ensign.triage/1"

# coverage.level
SCANNED = "scanned"                    # ClamAV checked the whole file
SWEPT = "swept"                        # too large for ClamAV: checked in slices only (partial)
NOT_FULLY_SCANNED = "not-fully-scanned"   # past a ClamAV limit, not swept (yet)
NOT_SCANNED = "not-scanned"            # an error, a credential file, or waiting to be scanned

# assessment.verdict
NOTHING_FOUND = "nothing-found"        # scanned whole, nothing found
LIKELY_FALSE_POSITIVE = "likely-false-positive"
TREAT_AS_REAL = "treat-as-real"
INVESTIGATE = "needs-investigation"
INCOMPLETE = "not-fully-scanned"       # nothing found, but not all of it was checked
UNKNOWN = "unknown"                    # not scanned, or changed since: nothing to go on

_VERDICT_WORDS = {
    NOTHING_FOUND: "Nothing found",
    LIKELY_FALSE_POSITIVE: "Likely a false positive",
    TREAT_AS_REAL: "Treat it as real",
    INVESTIGATE: "Needs investigation",
    INCOMPLETE: "Not fully scanned",
    UNKNOWN: "Unknown",
}


@dataclass
class Coverage:
    level: str
    detail: str


@dataclass
class OtherSignature:
    """Another signature found in the same content (ClamAV stops at the
    first match; Ensign asks for all of them)."""
    signature: str
    engine: str
    allowed: bool                     # you allowed this one
    known_family: str | None = None


@dataclass
class Detection:
    signature: str
    engine: str                       # clamav, clamav-yara (models.ENGINE_*)
    allowed: bool                     # you marked it a false positive (allow)
    description: str | None = None    # what the name means (explanations.py)
    note: str | None = None           # a hint about false positives, if any
    known_family: str | None = None   # a real malware family's name, if it is one
    also: list[OtherSignature] = field(default_factory=list)


@dataclass
class Origin:
    source: str                       # "package" or "steam"
    verdict: str                      # pkgdb / steam verdicts
    subject: str | None               # the package, or the game
    summary: str                      # one plain line
    backend: str | None = None        # the package manager (pacman, dpkg, rpm)


@dataclass
class Recheck:
    ran: bool
    status: str | None = None         # ScanStatus value of the check just now
    signature: str | None = None
    how: str | None = None            # "clamscan, whole file", or why it didn't run
    # What the check said, when it wasn't a plain answer: not fully scanned
    # (and what was skipped), an error, or a hit with a note that ClamAV
    # didn't scan all of it.
    detail: str | None = None
    debug: bool = False               # with ClamAV's debug log (--clamscan-debug): skips are seen


@dataclass
class Result:
    path: str
    size: int | None
    sha256: str | None
    changed: bool                     # the file differs from what was scanned
    stored_status: str                # what the last scan recorded
    last_scanned: str | None
    coverage: Coverage
    detection: Detection | None
    recheck: Recheck
    origin: list[Origin] = field(default_factory=list)
    # The second opinions that couldn't be had, each with why: never left
    # out as if they had nothing to say.
    origin_unchecked: list[str] = field(default_factory=list)
    signature: object | None = None   # sigmatch.Signature: what it says, and where it matched
    personal: object | None = None    # personal.Result: personal information found in it
    personal_unchecked: str | None = None   # why it wasn't checked for personal information (it exists)
    history: dict | None = None       # a command history file: the commands the signature matched in
    history_unread: str | None = None  # a command history file whose commands couldn't be shown: why
    # Past verdicts (history.py): what happened to this path, newest first.
    # None: the history couldn't be read (status_history_error says why).
    status_history: list | None = field(default_factory=list)
    status_history_error: str | None = None
    nature: str | None = None         # personal by what it is (bynature.what): "a search index", ...
    # The sandbox stopped ClamAV while it scanned this content: when it was
    # recorded (evidence.SOURCE_SANDBOX), and whether it happened again in
    # the check just now.
    sandbox_stopped: str | None = None
    sandbox_stopped_now: bool = False
    sandbox_scanned_since: bool = False   # a scan since then answered without being stopped
    verdict: str = UNKNOWN
    reasons: list[str] = field(default_factory=list)
    exists: bool = True               # False: the file is gone; the record is all that's left
    read_now: bool = True             # False: it couldn't be read just now, so sha256 is the last scan's

    def to_dict(self) -> dict:
        data = asdict(self)
        data = {"schema": SCHEMA, **data}
        data["assessment"] = {"verdict": data.pop("verdict"), "reasons": data.pop("reasons")}
        for part in (data.get("signature") or {}).get("parts", []):
            part.pop("raw", None)   # what searching needs; the decoded form is in "shown"
        return data


# ----------------------------------------------------------------------
# Origin: what the package manager and Steam say, asked now
# ----------------------------------------------------------------------

def origin(path: Path, sha256: str, unchecked: list[str] | None = None) -> list[Origin]:
    """What the package manager and Steam say about this exact content,
    asked now rather than taken from stored evidence. A check that fails
    doesn't stop the answer: it's added to `unchecked`, with the error's
    name (the details go to the log), never left out in silence."""
    from . import evidence, pkgdb, steam

    found: list[Origin] = []
    unchecked = unchecked if unchecked is not None else []
    try:
        state, package = pkgdb.origins([str(path)]).get(str(path), (pkgdb.UNKNOWN, None))
        backend = pkgdb.active().name
        # The package manager looked at the file on disk after it was hashed:
        # its answer is kept only as far as it holds for that content.
        answered = state
        state = evidence.package_answer(str(path), sha256, state)
        if package and answered != pkgdb.UNKNOWN and state == pkgdb.UNKNOWN:
            unchecked.append("the package manager answered about other content (the file changed "
                             "during the check)")
    except Exception as exc:
        log.exception("triage: asking the package manager about %s failed", path)
        unchecked.append(f"the package manager couldn't be asked ({type(exc).__name__})")
        state, package, backend = pkgdb.UNKNOWN, None, ""
    if package and state == pkgdb.FROM_PACKAGE:
        found.append(Origin("package", state, package,
                            f"installed by {package} ({backend}), unchanged since", backend))
    elif package and state == pkgdb.MODIFIED:
        found.append(Origin("package", state, package,
                            f"belongs to {package} ({backend}), but differs from what the package installed",
                            backend))
    elif package and state == pkgdb.OWNED:
        found.append(Origin("package", state, package,
                            f"belongs to {package} ({backend}); couldn't be compared with what the "
                            f"package installed", backend))
    try:
        answer = steam.check(steam.Records(), str(path), sha256)
    except Exception as exc:
        log.exception("triage: checking Steam's records for %s failed", path)
        unchecked.append(f"Steam's records couldn't be checked ({type(exc).__name__})")
        answer = None
    if answer is not None and answer.verdict == steam.MATCH:
        found.append(Origin("steam", answer.verdict, answer.game,
                            f"installed by Steam for {answer.game}, exactly as Steam's record of the "
                            f"current build lists it"))
    elif answer is not None and answer.verdict == steam.DIFFERS:
        found.append(Origin("steam", answer.verdict, answer.game,
                            f"a file of {answer.game}, but with other contents than Steam's record of "
                            f"the current build"))
    elif answer is not None and answer.verdict == steam.WORKSHOP:
        found.append(Origin("steam", answer.verdict, answer.game,
                            f"part of a Steam Workshop item for {answer.game} (community-made content)"))
    return found


# ----------------------------------------------------------------------
# Working it out
# ----------------------------------------------------------------------

def _coverage(status: str, result: str, threat: str | None) -> Coverage:
    from .scanner import NOT_SCANNED_PREFIX, SWEEP_HIT_PREFIX, SWEPT_PREFIX
    if result.startswith(SWEEP_HIT_PREFIX) or result.startswith(SWEPT_PREFIX):
        return Coverage(SWEPT, "Too large for ClamAV to scan whole. Ensign swept it: read it in "
                               "slices, plus checks for what slices miss. That finds byte patterns, "
                               "not what's inside compressed parts, so it's a partial check.")
    if status in (ScanStatus.CLEAN.value, ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value):
        return Coverage(SCANNED, "ClamAV scanned the whole file.")
    if status == ScanStatus.INCOMPLETE.value:
        from .clamd import partly_scanned
        partly = partly_scanned(result)
        if partly is not None:   # its matches allowed, or a limit noted next to a match
            return Coverage(NOT_FULLY_SCANNED, f"{partly}, so not all of it was checked.")
        if result.startswith(NOT_SCANNED_PREFIX):
            why = result[len(NOT_SCANNED_PREFIX):]
            return Coverage(NOT_FULLY_SCANNED, f"ClamAV couldn't be run on it ({why}), so it "
                                               f"wasn't checked.")
        why = f" ({threat})" if threat else ""
        return Coverage(NOT_FULLY_SCANNED, f"ClamAV stopped at one of its limits{why}, so not all of "
                                           f"it was checked.")
    if status == ScanStatus.ERROR.value:
        return Coverage(NOT_SCANNED, "The last check ended in an error, so it wasn't scanned.")
    if status == ScanStatus.CLASSIFIED.value:
        return Coverage(NOT_SCANNED, "Recorded without being opened (a credential file, from an "
                                     "older version of Ensign).")
    return Coverage(NOT_SCANNED, "Not scanned yet.")


def _cut_short_now(res: Result) -> None:
    """The check just now didn't scan all of the file: that decides the
    coverage, whatever the last scan recorded. A hit stays a hit, with the
    skip said."""
    from .clamd import CUT_SHORT_MARK
    rc = res.recheck
    if not rc.ran or not rc.detail:
        return
    if rc.status == ScanStatus.INCOMPLETE.value:
        res.coverage = Coverage(NOT_FULLY_SCANNED, f"Checked just now: ClamAV didn't scan all of it "
                                                   f"({rc.detail}).")
    elif rc.status == ScanStatus.INFECTED.value and CUT_SHORT_MARK in rc.detail:
        res.reasons.append(f"ClamAV flags it, but didn't scan all of it either ({rc.detail}): other "
                           f"parts weren't checked.")


def _assess(res: Result) -> None:
    """Fill in res.verdict and res.reasons from what's known."""
    from . import pkgdb, steam
    reasons = res.reasons
    if not res.exists:
        res.verdict = UNKNOWN
        reasons.append("The file no longer exists: what's shown is from the last scan, about a file "
                       "that's gone.")
        return
    if not res.read_now:
        reasons.append(f"It couldn't be read just now ({res.recheck.how}), so this comes from the last "
                       f"scan, unchecked.")
    if res.changed:
        res.verdict = UNKNOWN
        reasons.append("The file has changed since it was scanned, so the record is about other "
                       "content. Scan it again.")
        return
    if res.detection is None:
        _cut_short_now(res)
        if res.recheck.ran and res.recheck.status == ScanStatus.INFECTED.value:
            res.verdict = INVESTIGATE
            reasons.append(f"ClamAV flags it now ({res.recheck.signature}), though the last scan "
                           f"didn't. Newer signatures, most likely. Scan it again to record it.")
        elif res.coverage.level == SCANNED:
            res.verdict = NOTHING_FOUND
            reasons.append("ClamAV scanned the whole file and found nothing.")
            if not res.recheck.debug:
                reasons.append("A few of ClamAV's limits skip content without saying so. "
                               "triage PATH --clamscan-debug checks again with ClamAV's debug log, "
                               "which shows what it skipped.")
        elif res.coverage.level in (SWEPT, NOT_FULLY_SCANNED):
            res.verdict = INCOMPLETE
            reasons.append("Nothing was found, but not all of the file was checked, so it can't be "
                           "called clean.")
        else:
            res.verdict = UNKNOWN
            reasons.append("It hasn't been scanned, so there's nothing to go on.")
        return

    det = res.detection
    _cut_short_now(res)
    if res.recheck.ran and res.recheck.status == ScanStatus.CLEAN.value:
        res.verdict = LIKELY_FALSE_POSITIVE
        reasons.append("ClamAV no longer flags it with its current signatures: the detection was "
                       "most likely fixed. The next scan updates the record.")
        return
    families = [f for f in [det.known_family, *(o.known_family for o in det.also)] if f]
    if families:
        res.verdict = TREAT_AS_REAL
        named = ", ".join(dict.fromkeys(families))
        which = "" if det.known_family else " in another signature found in the same file"
        reasons.append(f"ClamAV names a known malware family ({named}){which}. False positives "
                       f"under such names are rare.")
        if any(o.verdict in (steam.MATCH, pkgdb.FROM_PACKAGE) for o in res.origin):
            reasons.append("Where it came from doesn't change that: real malware has shipped inside "
                           "official game builds and packages.")
        return
    if any(o.verdict in (pkgdb.MODIFIED, steam.DIFFERS) for o in res.origin):
        res.verdict = INVESTIGATE
        reasons.append("It differs from what was installed, so it isn't the file that was shipped. "
                       "An update in progress can cause this too.")
        return
    if any(o.source == "package" and o.verdict == pkgdb.FROM_PACKAGE for o in res.origin):
        res.verdict = LIKELY_FALSE_POSITIVE
        reasons.append("Your package manager installed exactly this content, and it hasn't changed.")
        return
    res.verdict = INVESTIGATE
    if any(o.verdict == steam.MATCH for o in res.origin):
        reasons.append("Steam installed exactly this file. That shows where it came from, not that "
                       "it's safe: games have shipped malware in their official builds.")
    elif any(o.verdict == steam.WORKSHOP for o in res.origin):
        reasons.append("It's community-made Workshop content, which isn't reviewed like a game's "
                       "own build.")
    else:
        reasons.append("Nothing Ensign can check vouches for where it came from.")
    if det.note:
        reasons.append(det.note)
    if res.coverage.level == SWEPT:
        reasons.append("ClamAV can't scan it whole, so this can't be confirmed by scanning it again.")
    if det.allowed:
        reasons.append("You marked it a false positive (allow). That stands until the file or the "
                       "signature changes.")


def _sandbox(res: Result) -> None:
    """What the sandbox stopping ClamAV on this content means for the
    answer. It's evidence about the file, never a verdict about it: ClamAV
    found nothing, it was stopped."""
    if res.sandbox_stopped_now:
        if res.verdict in (UNKNOWN, NOTHING_FOUND, INCOMPLETE):
            res.verdict = INVESTIGATE
        res.reasons.insert(0, "The sandbox stopped ClamAV again just now, while it scanned this file: "
                              "ClamAV made a system call it never needs. The file may have been made "
                              "to attack ClamAV. If many files do this at once, it's an update instead: "
                              "`sudo journalctl -k -g type=1326` names the call.")
    elif res.sandbox_stopped:
        now = res.recheck.ran and res.recheck.status in (ScanStatus.CLEAN.value, ScanStatus.INFECTED.value)
        if now or res.sandbox_scanned_since:
            res.reasons.append(f"The sandbox once stopped ClamAV while it scanned this exact content "
                               f"({res.sandbox_stopped}). ClamAV has scanned it {'just now' if now else 'since'} "
                               f"without being stopped, which points to an update that needed a new "
                               f"system call rather than to the file.")
            return
        if res.verdict in (UNKNOWN, NOTHING_FOUND, INCOMPLETE):
            res.verdict = INVESTIGATE
        res.reasons.insert(0, f"The sandbox stopped ClamAV while it scanned this exact content "
                              f"({res.sandbox_stopped}): ClamAV made a system call it never needs. The "
                              f"file may have been made to attack ClamAV, or an update needed a call "
                              f"the sandbox didn't allow yet. If many files did this at once, it's the "
                              f"update. `sudo journalctl -k -g type=1326` names the call.")


def triage(scanner, path_text: str, recheck: bool = True) -> Result | None:
    """Everything Ensign knows about one file, or None if it has no record
    of it (said on screen). `recheck`: scan it again with the current
    signatures (needs clamd running, and clamscan)."""
    from .explanations import explain_threat, known_family
    from .fpreport import _hashes, _rescan
    from .scanner import SWEEP_HIT_PREFIX

    path = Path(path_text)
    with Session(scanner.engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
        if record is None:
            print_unwrapped(f"[yellow]No record:[/yellow] {shown(path)}\n  Ensign hasn't scanned this "
                            f"file. Scan it first.")
            return None
        status, stored, threat = record.scan_status, record.file_hash or None, record.threat_name
        engine, result = record.threat_engine, record.scan_result or ""
        size, when = record.file_size, record.last_scanned
        from .findings import signatures
        every = signatures(session, [record])[record.id]
        from .evidence import sandbox_stop
        stop = sandbox_stop(session, record.id, stored)
        stopped_at = (stop.checked_at.strftime("%Y-%m-%d") if stop is not None and stop.checked_at
                      else "an earlier scan" if stop is not None else None)
        from . import history as status_history
        try:
            past, past_error = [status_history.as_dict(r) for r in
                                status_history.for_path(session, str(path))], None
        except Exception as exc:   # said, never shown as "nothing recorded"
            session.rollback()
            past, past_error = None, f"{type(exc).__name__}: {exc}".splitlines()[0]
        answered = (ScanStatus.CLEAN.value, ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value)
        scanned_since = bool(stop is not None and stop.checked_at and when and status in answered
                             and when > stop.checked_at)

    coverage = _coverage(status, result, threat)
    detection = None
    if status in (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value) and threat:
        from .models import ENGINE_CLAMAV
        explained = explain_threat(threat)
        from .allowlist import allowed_keys, key
        done = allowed_keys(scanner.engine) if len(every) > 1 else set()
        detection = Detection(threat, engine or ENGINE_CLAMAV, status == ScanStatus.ALLOWED.value,
                              explained.description if explained else None,
                              explained.false_positive_note if explained else None,
                              known_family(threat),
                              [OtherSignature(name, found_by, key(stored, name, found_by) in done,
                                              known_family(name))
                               for name, found_by in every if name != threat])

    sha256, changed, check = stored, False, Recheck(False, how="not asked")
    stopped_now = False
    exists, read_now = True, True
    try:
        fd, st = open_for_scan(path)
    except (OSError, NotScannable) as exc:
        exists = not isinstance(exc, FileNotFoundError)
        read_now = False
        check = Recheck(False, how="the file no longer exists" if not exists
                        else f"can't open it: {exc.strerror if isinstance(exc, OSError) and exc.strerror else exc}")
        fd = None
    if fd is not None:
        try:
            sha256 = _hashes(fd)[0]
        except OSError as exc:
            # Opened, but a read failed (a disk error, say): answered from the
            # record, like a file that can't be opened, never a crash that
            # takes every other path's answer with it.
            os.close(fd)
            fd, sha256, read_now = None, stored, False
            check = Recheck(False, how=f"couldn't read it just now: {exc.strerror or exc}")
        except BaseException:
            os.close(fd)
            raise
    if fd is not None:
        try:
            size = st.st_size
            changed = bool(stored) and sha256 != stored
            if changed:
                check = Recheck(False, how="the file changed since it was scanned")
            elif result.startswith(SWEEP_HIT_PREFIX) or coverage.level == SWEPT:
                check = Recheck(False, how="too large for ClamAV to scan whole")
            elif recheck:
                try:
                    outcome, how = _rescan(scanner, fd, path, st.st_size)
                except OSError as exc:
                    outcome, how = None, f"clamscan couldn't be run ({exc})"
                except Exception as exc:   # no usable clamscan, or clamd running as root, say: refuse, don't crash
                    outcome, how = None, str(exc) or type(exc).__name__
                if outcome is None:
                    check = Recheck(False, how=how)
                else:
                    from .clamd import CUT_SHORT_MARK
                    debug = bool(getattr(scanner, "clamscan_debug", False))
                    plain = outcome.status in (ScanStatus.CLEAN, ScanStatus.INFECTED) and \
                        CUT_SHORT_MARK not in (outcome.raw or "")
                    check = Recheck(True, outcome.status.value, outcome.threat_name,
                                    how + (", with its debug log" if debug else ""),
                                    None if plain else outcome.raw, debug)
                    from .clamd import stopped_by_sandbox
                    stopped_now = stopped_by_sandbox(outcome.raw)
        except BaseException:
            os.close(fd)
            raise
    res = Result(str(path), size, sha256, changed, status,
                 when.strftime("%Y-%m-%d %H:%M UTC") if isinstance(when, datetime) else None,
                 coverage, detection, check, exists=exists, read_now=read_now,
                 status_history=past, status_history_error=past_error)
    try:
        _evidence(scanner, res, fd)
    finally:
        if fd is not None:
            os.close(fd)
    if not changed:   # recorded for the content that was scanned: still this content
        res.sandbox_stopped = stopped_at
        res.sandbox_scanned_since = scanned_since
    res.sandbox_stopped_now = stopped_now
    _assess(res)
    _sandbox(res)
    if res.history is not None and res.history["commands"]:
        res.reasons.append("It's a command history file: the signature matched in commands it records "
                           "(below). Whether they ran knowingly decides what to do; see History.")
    return res


def _evidence(scanner, res: Result, fd: int | None) -> None:
    """Add to `res` the evidence about the content triage hashed: read
    through triage's own descriptor (/proc/self/fd), never the path again,
    which may name another file by now. Content changed in place since
    then gets no matches shown (sigmatch checks it against res.sha256) and
    no personal check."""
    path = Path(res.path)
    here = Path(f"/proc/self/fd/{fd}") if fd is not None else path
    fresh = res.read_now and not res.changed
    if fresh and res.sha256 and (res.detection is not None
                                 or res.recheck.status == ScanStatus.INFECTED.value):
        res.origin = origin(path, res.sha256, res.origin_unchecked)
        name = res.detection.signature if res.detection is not None else res.recheck.signature
        if name and res.size is not None:
            from . import sigmatch
            res.signature = sigmatch.locate(scanner._rules_db_dir(), name, here, res.size, sha256=res.sha256,
                                            memory_percent=scanner.config.yara_memory_percent)
    if fresh:
        from . import personal
        try:
            res.personal = personal.check(here)
        except OSError as exc:
            res.personal, res.personal_unchecked = None, personal.why_unchecked(exc)
        if res.personal is not None and res.personal.sha256 != res.sha256:
            # About other content than the hash shown.
            res.personal, res.personal_unchecked = None, "it changed while it was being checked"
    elif res.exists:
        # Said, never left silent: no Personal line reads like a check that
        # found nothing.
        res.personal_unchecked = ("it changed since it was scanned" if res.changed
                                  else "it couldn't be opened")
    from . import bynature
    res.nature = bynature.what(res.path)
    if fresh and res.signature is not None:
        from . import shellhist
        if shellhist.is_history(res.path):
            res.history, res.history_unread = read_history(here, res.sha256, res.signature)



# What to do about a command a signature matched in, in a history file.
HISTORY_ADVICE = (
    "Did you run these knowingly: a search, a test, something you pasted to study? Then nothing "
    "harmful ran, and tools/scrub-history in Ensign's repository removes them. If you don't "
    "recognise them, treat them as something that ran as you, and keep the file as it is for now: "
    "it's the evidence. Copy it somewhere only you can read, run ensign-scan persistence for "
    "anything they set up to start by itself, scan wherever they downloaded to, and change any "
    "password or token typed around then. Clean the history afterwards.")


# A matched command longer than this isn't printed: its span is given, and
# a way to read it (_show_history). A terminal is no place for megabytes.
SHOW_BYTES = 64 * 1024
SHOW_LINES = 200


def history(path: Path, sha256: str, sig) -> dict | None:
    """read_history's commands, or None (see read_history for why)."""
    return read_history(path, sha256, sig)[0]


def read_history(path: Path, sha256: str, sig) -> tuple[dict | None, str | None]:
    """For a command history file: the commands the signature's matches
    are in, each shown with its credentials masked and the signature's own
    text broken (sigmatch.BREAK), and when the file says it ran; a command
    too long to show (SHOW_BYTES, SHOW_LINES) is given by its span instead.
    Read in pieces (shellhist.commands_at): a "history" is one by its name,
    so it can be any size. (commands, None), or (None, why not): the file
    isn't the content triaged any more, or can't be opened or read."""
    try:
        fd, before = open_for_scan(path)
    except OSError as exc:
        return None, f"it couldn't be opened ({exc.strerror or exc})"
    except NotScannable as exc:
        return None, f"it couldn't be opened ({exc})"
    try:
        got = _history(fd, before, sha256, sig)
    except OSError as exc:
        return None, f"its commands couldn't be read ({exc.strerror or exc})"
    finally:
        os.close(fd)
    return (None, got) if isinstance(got, str) else (got, None)


def _history(fd: int, before: os.stat_result, sha256: str, sig) -> dict | str:
    """The commands, or why they can't be shown."""
    from . import personal, shellhist, sigmatch
    if sha256_fd(fd) != sha256:
        return "it changed since it was hashed"   # about other content
    size = before.st_size
    offsets = [m.offset for part in sig.parts for m in part.matches]
    split = shellhist.commands_at(fd, size, offsets)
    needles = sigmatch._needles(sig)
    found: dict[int, dict] = {}
    unmapped = 0
    for part in sig.parts:
        unmapped += max(0, part.total - len(part.matches))   # matches past MAX_MATCHES: not placed
        for m in part.matches:
            command = split.commands.get(m.offset)
            if command is None:
                unmapped += 1
                continue
            entry = found.get(command.start)
            if entry is None:
                when = (datetime.fromtimestamp(command.when, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                        if command.when is not None else None)
                length = command.end - command.start
                text = None
                if length <= SHOW_BYTES:
                    raw = os.pread(fd, length, command.start)
                    if len(raw) != length:
                        return "it came up shorter than its size while it was read"
                    if len(raw.splitlines()) <= SHOW_LINES:
                        body = shellhist.text(raw, shellhist.Command(0, length, command.when))
                        text = sigmatch._break(personal.masked(body).decode("utf-8", "replace"), needles)
                entry = found[command.start] = {"offset": command.start, "length": length, "when": when,
                                                 "command": text, "too_long": text is None, "parts": []}
            label = part.index if part.index is not None else part.kind
            if label not in entry["parts"]:
                entry["parts"].append(label)
    if changed_since_open(fd, before):
        return "it changed while it was read"   # the commands may be about other content
    return {"form": split.form, "exact": split.exact, "commands": [found[k] for k in sorted(found)],
            "unmapped": unmapped, "advice": HISTORY_ADVICE}


# ----------------------------------------------------------------------
# On screen
# ----------------------------------------------------------------------

_VERDICT_COLOURS = {NOTHING_FOUND: "green", LIKELY_FALSE_POSITIVE: "green", TREAT_AS_REAL: "bold red",
                    INVESTIGATE: "yellow", INCOMPLETE: "yellow", UNKNOWN: "yellow"}

_COVERAGE_WORDS = {SCANNED: "Scanned whole", SWEPT: "Swept (partial)",
                   NOT_FULLY_SCANNED: "Not fully scanned", NOT_SCANNED: "Not scanned"}


def _read_command(path: str, c: dict) -> str:
    """A command line that prints one command of the history, safely."""
    return (f"tail -c +{c['offset'] + 1} {shell_quote(path)} | head -c {c['length']} | cat -v | less")


def _show_history(h: dict, path: str) -> None:
    print("  History:      [bold]a command history file:[/bold] it records commands, it doesn't run them.")
    if not h["commands"]:
        print_unwrapped("                [dim]Where the signature matched couldn't be placed in a command.[/dim]")
    else:
        print_unwrapped(f"                The signature matched in {len(h['commands'])} "
                        f"command{'s' if len(h['commands']) != 1 else ''} ({shown(h['form'])}):")
    for c in h["commands"]:
        when = f"run {c['when']}" if c["when"] else "no time recorded"
        if c["command"] is None:   # too long for a terminal: where it is, and how to read it
            end = c["offset"] + c["length"]
            print_unwrapped(f"                [bold]{shown(when)}[/bold] [dim](bytes {c['offset']:,}–{end:,}, "
                            f"{human_size(c['length'])}: too long to show here)[/dim]")
            print_unwrapped(f"                  Read it with: {shown(_read_command(path, c))}")
            print_unwrapped("                  [dim]That shows the file as it is when you run it, with control "
                            "characters written out (cat -v), and nothing masked.[/dim]")
            continue
        print_unwrapped(f"                [bold]{shown(when)}[/bold] [dim](byte {c['offset']:,})[/dim]")
        for line in c["command"].split("\n"):
            print_unwrapped(f"                  {shown(line)}")
    if h["unmapped"]:
        print_unwrapped(f"                [dim]{h['unmapped']:,} more match{'es' if h['unmapped'] != 1 else ''} "
                        f"weren't placed in a command (only the first ones of each part are kept).[/dim]")
    if not h["exact"]:
        print_unwrapped("                [dim]Where one command ends and the next begins is a guess: this "
                        "history doesn't mark it (no timestamps).[/dim]")
    if any(c["when"] for c in h["commands"]):
        print_unwrapped("                [dim]The times are the shell's own record, which anything running "
                        "as you can edit: a hint, not proof.[/dim]")
    print_unwrapped(f"                [yellow]{shown(h['advice'])}[/yellow]")


def _show_past(res: Result) -> None:
    """Past verdicts: what the status history recorded about this path."""
    if res.status_history is None:
        print_unwrapped(f"  Past verdicts: [yellow]the history couldn't be read[/yellow] "
                        f"({shown(res.status_history_error or 'unknown reason')})")
        return
    if not res.status_history:
        print_unwrapped("  Past verdicts: [dim]nothing recorded (the history keeps what happened to "
                        "flagged files, files changed after a long rest, and package checks)[/dim]")
        return
    print("  Past verdicts:")
    for e in res.status_history:
        change = ""
        if e["status_before"] or e["status_after"]:
            change = f"  {e['status_before'] or 'new'} → {e['status_after'] or 'record removed'}"
        sig = f"  {e['signature']}" if e["signature"] else ""
        where = ""
        if e["other_path"] and e["other_path"] == res.path:
            where = f"  (to {e['path']})"
        elif e["other_path"]:
            where = f"  (from {e['other_path']})"
        print_unwrapped(f"                {shown((e['at'] or '')[:16].replace('T', ' '))} UTC  "
                        f"{shown(e['event'] + change + sig + where)}")
        for text in (e.get("detail") or "").split("\n") if e.get("detail") else ():
            print_unwrapped(f"                  [dim]{shown(text)}[/dim]")
        if e["event"] == "dormant-changed":
            state = "acknowledged" if e.get("acknowledged") else "listed until acknowledged"
            print_unwrapped(f"                  [dim]{state}: {shown(e.get('resolution') or 'not checked yet')}[/dim]")


def show(res: Result) -> None:
    colour = _VERDICT_COLOURS.get(res.verdict, "yellow")
    print(f"\n[bold]Triage:[/bold] {shown(res.path)}")
    print(f"  [{colour}]{_VERDICT_WORDS.get(res.verdict, res.verdict)}[/{colour}]")
    for reason in res.reasons:
        print_unwrapped(f"    - {shown(reason)}")
    print(f"  Coverage:     {_COVERAGE_WORDS.get(res.coverage.level, res.coverage.level)}")
    print_unwrapped(f"                [dim]{shown(res.coverage.detail)}[/dim]")
    if res.detection:
        d = res.detection
        flag = " (you allowed it)" if d.allowed else ""
        print(f"  Detection:    {shown(d.signature)} [dim]by {d.engine}{flag}[/dim]")
        if d.description:
            print_unwrapped(f"                [dim]{shown(d.description)}[/dim]")
        for o in d.also:
            mark = " (you allowed it)" if o.allowed else ""
            print(f"  Also:         {shown(o.signature)} [dim]by {o.engine}{mark}[/dim]")
    if res.signature is not None:
        _show_signature(res.signature)
    for o in res.origin:
        label = "Package:" if o.source == "package" else "Steam:"
        print_unwrapped(f"  {label:<14}{shown(o.summary)}")
    for why in res.origin_unchecked:
        print_unwrapped(f"  [yellow]{'Not checked:':<14}{shown(why)}[/yellow]")
    _show_past(res)
    if res.history is not None:
        _show_history(res.history, res.path)
    elif res.history_unread:
        print_unwrapped(f"  [yellow]History:      a command history file: {shown(res.history_unread)}[/yellow]")
    nature = res.nature
    unchecked = f"not checked: {res.personal_unchecked}" if res.personal_unchecked else None
    if res.personal is None and nature is not None:
        from .personal import warning
        from .reports import personal_block
        notice = warning(None, nature=nature)
        if unchecked:
            notice.lines.insert(1, unchecked[0].upper() + unchecked[1:] + ".")
        print("  Personal:")
        personal_block(notice, 16)
    elif res.personal is None and unchecked:
        print_unwrapped(f"  {'Personal:':<14}{shown(unchecked)}")
    if res.personal is not None:
        from .personal import CAVEAT
        p = res.personal
        if p.found or nature is not None:
            from .personal import warning
            from .reports import personal_block
            from . import pkgdb, steam
            shipped = next(("Steam" if o.verdict == steam.MATCH else "the package manager"
                            for o in res.origin if o.verdict in (steam.MATCH, pkgdb.FROM_PACKAGE)), None)
            notice = warning(p, shipped if p.sha256 == res.sha256 else None, nature)
            if notice.loud:   # the red block, as in the lists and report
                print("  Personal:")
                personal_block(notice, 16)
            else:
                for i, line in enumerate(notice.lines):
                    print_unwrapped(f"  {'Personal:' if i == 0 else '':<14}{shown(line)}")
        else:
            print("  Personal:     none of what Ensign looks for")
        print_unwrapped(f"                [dim]{shown(' '.join(filter(None, [p.note, CAVEAT])))}[/dim]")
    c = res.recheck
    if c.ran:
        now = f"flagged as {c.signature}" if c.status == ScanStatus.INFECTED.value else c.status
        print(f"  Checked now:  {shown(now)} [dim]({shown(c.how)})[/dim]")
    else:
        print(f"  Checked now:  [dim]not checked again: {shown(c.how)}[/dim]")
    if res.size is not None:
        print(f"  Size:         {human_size(res.size)}")
    if res.sha256:
        print(f"  SHA-256:      {res.sha256}")
    if res.last_scanned:
        print(f"  Last scanned: {res.last_scanned}")


def _show_signature(sig) -> None:
    from .sigmatch import BREAK, SHOWN_MATCHES
    if not sig.found:
        what = f"{sig.kind}. " if sig.kind else ""
        print_unwrapped(f"  Signature:    [dim]{shown(what + (sig.note or 'not found'))}[/dim]")
        return
    where = f", for {sig.target}" if sig.target else ""
    print_unwrapped(f"  Signature:    {shown(sig.kind or '?')}, from {shown(sig.database or '?')}{shown(where)}")
    if sig.note:
        print_unwrapped(f"                [dim]{shown(sig.note)}[/dim]")
    if sig.expression is not None:
        held = {True: "holds on the raw file", False: "doesn't hold on the raw file",
                None: "not evaluated: not every part could be searched"}[sig.holds]
        print_unwrapped(f"                Expression {shown(sig.expression)}: {held}")
    for part in sig.parts:
        label = f"part {part.index}" if part.index is not None else part.kind
        place = f" at {part.position}" if part.position and part.position not in ("any", "whole file") else ""
        mods = f" ({part.modifiers})" if part.modifiers else ""
        print_unwrapped(f"                [bold]{shown(label)}[/bold]{shown(mods)}: {shown(part.shown)}{shown(place)}")
        if part.matches:
            more = f", first {SHOWN_MATCHES} shown" if part.total > SHOWN_MATCHES else ""
            print(f"                  found {part.total}×{more}:")
            for m in part.matches[:SHOWN_MATCHES]:
                print_unwrapped(f"                  byte {m.offset:,}: [dim]{shown(m.preview)}[/dim]")
        if part.note:
            print_unwrapped(f"                  [dim]{shown(part.note)}[/dim]")
    if any(BREAK in part.shown or any(BREAK in m.preview for m in part.matches) for part in sig.parts):
        print_unwrapped(f"                [dim]{BREAK} is a break Ensign adds inside the signature's own "
                        f"text, so a copy of this output isn't flagged for holding it. The hex is "
                        f"exact.[/dim]")


def run(scanner, paths: list[str], recheck: bool, json_out=None) -> int:
    """triage for each path, on screen, or as one JSON list written to
    json_out. Returns how many paths had no record."""
    import json
    results, missing = [], 0
    for p in paths:
        res = triage(scanner, p, recheck=recheck)
        if res is None:
            missing += 1
            results.append({"schema": SCHEMA, "path": p, "error": "no record: scan it first"})
        elif json_out is None:
            show(res)
        else:
            results.append(res.to_dict())
    if json_out is not None:
        json_out.write(json.dumps(results, indent=2) + "\n")
        json_out.flush()
    return missing

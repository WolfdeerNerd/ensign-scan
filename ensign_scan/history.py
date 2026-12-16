"""Per-file status history: what happened to a file, and when.

Only what matters is recorded (docs/Status_History_Design.md):

- status: a file becoming flagged (infected or allowed) or unflagged, and
  any verdict change of a file that was ever flagged;
- flagged-changed: new content in a file that was ever flagged;
- moved / copied: content that was flagged appearing at another path, with
  the earlier path gone (moved) or still there (copied);
- gone: the record of a file that was ever flagged, purged;
- dormant-changed: a file left alone for a long time, changed;
- steam: the Steam watch listing a finding for the first time;
- package-modified / package-restored: a file a scan saw change differs
  from what its package installed, or matches it again (pkgcheck);
- package-unowned-new: a new file no package owns, in a folder a package
  owns (pkgcheck).

Never recorded: a new clean file, a clean file changing and staying clean,
a rescan with the same verdict. On a machine where a hundred thousand
files change in a day, that keeps the history to the size of what was
found, rather than of what moved.

Every function here writes into the caller's session, before the caller
commits: a verdict is saved with its history, or not at all."""

from __future__ import annotations

import os
from datetime import datetime, timezone

from sqlalchemy import or_
from sqlalchemy.orm import Session

from .models import ENGINE_CLAMAV, History, ScanStatus

FLAGGED = frozenset({ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value})

STATUS = "status"
FLAGGED_CHANGED = "flagged-changed"
MOVED = "moved"
COPIED = "copied"
GONE = "gone"
DORMANT_CHANGED = "dormant-changed"
STEAM = "steam"
PACKAGE_MODIFIED = "package-modified"
PACKAGE_RESTORED = "package-restored"
PACKAGE_UNOWNED_NEW = "package-unowned-new"

# A file whose previous content Ensign had seen since at least this many
# days ago (files.content_since_ns) gets a dormant-changed line when the
# content changes, whatever dormant_after_days says about listing it (0
# turns only the listing off).
DORMANT_DAYS = 270
_NS_PER_DAY = 86_400 * 10**9


# The events that say something about a file's verdict. Others (a dormant
# change, a Steam finding) are written whatever the verdict, so they don't
# make a path "ever flagged".
VERDICT_EVENTS = (STATUS, FLAGGED_CHANGED, MOVED, COPIED, GONE)


def ever_flagged(session: Session, path: str) -> bool:
    """Whether the history has a verdict event about this path."""
    return session.query(History.id).filter(History.path == path,
                                            History.event.in_(VERDICT_EVENTS)).first() is not None


def _flagged_elsewhere(session: Session, digest: str, path: str) -> list[str]:
    """The other paths this exact content was flagged at, newest first. Only
    rows where the content was flagged count: a once-flagged file later
    cleaned to common content (a blank template, say) doesn't make every
    file with that content a copy of it."""
    found: list[str] = []
    rows = (session.query(History.path)
            .filter(History.content_hash == digest, History.status_after.in_(FLAGGED))
            .order_by(History.at.desc(), History.id.desc()))
    for (other,) in rows:
        if other != path and other not in found:
            found.append(other)
    return found


def _add(session: Session, event: str, path: str, *, status_before: str | None,
         status_after: str | None, content_hash: str, previous_hash: str | None = None,
         other_path: str | None = None, signature: str | None = None, engine: str | None = None,
         detail: str | None = None) -> History:
    row = History(event=event, path=path, other_path=other_path, status_before=status_before,
                  status_after=status_after, content_hash=content_hash or "",
                  previous_hash=previous_hash or None, signature=signature,
                  engine=(engine or ENGINE_CLAMAV) if signature else engine, detail=detail)
    session.add(row)
    return row


def observe(session: Session, path: str, *, created: bool, status_before: str | None,
            status_after: str | None, hash_before: str | None, hash_after: str | None,
            signature: str | None = None, engine: str | None = None) -> History | None:
    """Record what this save of a file's record means, if it matters.
    `created`: the path had no record before. Hashes are the stored ones:
    "" for a credential file, whose hash isn't kept, so its content changes
    can't be told apart (only its verdict changes are recorded). Returns the
    row written, or None."""
    hash_after = hash_after or ""
    content_changed = bool(hash_before) and bool(hash_after) and hash_before != hash_after
    if not created and status_before == status_after and not content_changed:
        return None
    if created and hash_after:
        earlier = _flagged_elsewhere(session, hash_after, path)
        if earlier:
            still_there, unknown = [], []
            for p in earlier:
                try:
                    os.lstat(p)
                    still_there.append(p)
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError as exc:   # can't be checked: never claimed gone
                    unknown.append((p, exc.strerror or type(exc).__name__))
            if still_there or unknown:
                detail = None
                if not still_there:
                    detail = (f"{unknown[0][0]} couldn't be checked ({unknown[0][1]}): "
                              "it may still be there, or this may be a move")
                return _add(session, COPIED, path, other_path=(still_there or [unknown[0][0]])[0],
                            status_before=None, status_after=status_after, content_hash=hash_after,
                            signature=signature, engine=engine, detail=detail)
            return _add(session, MOVED, path, other_path=earlier[0], status_before=None,
                        status_after=status_after, content_hash=hash_after, signature=signature,
                        engine=engine)
    if not (status_before in FLAGGED or status_after in FLAGGED or (not created and ever_flagged(session, path))):
        return None
    if content_changed:
        return _add(session, FLAGGED_CHANGED, path, status_before=status_before, status_after=status_after,
                    content_hash=hash_after, previous_hash=hash_before, signature=signature, engine=engine)
    if status_before == status_after:
        return None
    return _add(session, STATUS, path, status_before=status_before, status_after=status_after,
                content_hash=hash_after, signature=signature, engine=engine)


def dormant(session: Session, path: str, *, content_since_ns: int | None, hash_before: str | None,
            hash_after: str | None, days: int, now_ns: int) -> History | None:
    """Record a dormant change: the content changed, and Ensign had seen the
    content before it since at least `days` ago (files.content_since_ns,
    which renewing the modification time doesn't move). Hashes are the
    stored ones, so a credential file (no hash kept) can't be told apart
    and isn't recorded. Explained (or not) at the end of the run:
    explain_dormant()."""
    if not (hash_before and hash_after and hash_before != hash_after) or content_since_ns is None:
        return None
    age = (now_ns - content_since_ns) // _NS_PER_DAY
    if age < days:
        return None
    return _add(session, DORMANT_CHANGED, path, status_before=None, status_after=None,
                content_hash=hash_after, previous_hash=hash_before,
                detail=f"untouched for {age} days before this change")


def explain_dormant(engine) -> int:
    """For each dormant change not yet looked at: is the new content exactly
    what the installed package ships (the package manager, as for a flagged
    file: evidence.package_answer), or what Steam's record of the installed
    build lists? Then it's explained: recorded, acknowledged, not listed.
    Otherwise its resolution says why not, and it stays listed. Every run
    asks again about each one not yet acknowledged, so an answer that
    couldn't be had once (the package manager busy, say) can still come. A
    check that fails or can't run explains nothing: the row stays listed,
    saying it wasn't checked this run and why. Returns how many were
    explained."""
    import logging

    from . import longrun, pkgdb

    log = logging.getLogger(__name__)
    with Session(engine) as session:
        rows = (session.query(History)
                .filter(History.event == DORMANT_CHANGED, History.acknowledged_at.is_(None)).all())
        if not rows:
            return 0
        try:
            answers = pkgdb.origins(sorted({r.path for r in rows}))
        except Exception as exc:   # explains nothing; said on each row, and asked again next run
            log.exception("could not ask the package manager about files that changed after a long rest")
            why = f"not checked this run: the package manager couldn't be asked ({type(exc).__name__}: {exc})"
            for row in rows:
                row.resolution = why.splitlines()[0]
            session.commit()
            return 0
        # Steam's check hashes each game file: a large update takes a while, and is logged.
        with longrun.Watch(f"checking {len(rows)} file(s) changed after a long rest against the "
                           f"package manager and Steam"):
            explained = _explain(rows, answers, log)
        session.commit()
        return explained


def _explain(rows: list[History], answers: dict, log) -> int:
    from . import evidence, pkgdb, steam
    from .models import utcnow

    records, explained = None, 0
    for row in rows:
        state, package = answers.get(row.path, (pkgdb.UNKNOWN, None))
        state = evidence.package_answer(row.path, row.content_hash, state)
        if state == pkgdb.FROM_PACKAGE:
            row.resolution = f"what the installed package {package} ships"
            row.acknowledged_at = utcnow()
            explained += 1
            continue
        said = {pkgdb.MODIFIED: f"differs from what {package} installed",
                pkgdb.OWNED: f"owned by {package}, but couldn't be compared",
                pkgdb.UNOWNED: "no package owns it"}.get(state, "the package manager couldn't tell")
        if "/steamapps/common/" in row.path:
            try:
                records = records or steam.Records()
                answer = steam.check(records, row.path, row.content_hash)
            except Exception as exc:   # unanswered: said on the row, asked again next run
                log.exception("could not check a changed file against Steam's records")
                row.resolution = (f"not checked this run: Steam's records couldn't be read "
                                  f"({type(exc).__name__}: {exc})").splitlines()[0]
                continue
            if answer is not None and answer.verdict == steam.MATCH:
                row.resolution = f"what Steam's record of {answer.game} lists"
                row.acknowledged_at = utcnow()
                explained += 1
                continue
            said += "; Steam's record doesn't list it with this content"
        row.resolution = f"not explained: {said}"
    return explained


def pending_dormant(engine, paths: list[str] | None = None) -> list[History]:
    """Dormant changes listed until acknowledged, oldest first; only under
    `paths` when given."""
    from .models import path_under

    with Session(engine) as session:
        q = session.query(History).filter(History.event == DORMANT_CHANGED, History.acknowledged_at.is_(None))
        if paths:
            q = q.filter(or_(*[or_(History.path == p, path_under(History.path, p)) for p in paths]))
        rows = q.order_by(History.at, History.id).all()
        session.expunge_all()
        return rows


def acknowledge_dormant(engine, path: str | None) -> int:
    """Mark the listed dormant changes of `path` (None: all) as looked at.
    Returns how many."""
    from .models import utcnow

    with Session(engine) as session:
        q = session.query(History).filter(History.event == DORMANT_CHANGED, History.acknowledged_at.is_(None))
        if path is not None:
            q = q.filter(History.path == path)
        rows = q.all()
        now = utcnow()
        for row in rows:
            row.acknowledged_at = now
            if row.resolution is None:
                row.resolution = "acknowledged before it was checked"
        session.commit()
        return len(rows)


def steam_ids(session: Session) -> set[str]:
    """The Steam watch finding IDs that already have a steam line (the
    first line of its detail is "ID: <id>")."""
    found = set()
    for (detail,) in session.query(History.detail).filter(History.event == STEAM):
        first = (detail or "").split("\n", 1)[0]
        if first.startswith("ID: "):
            found.add(first[4:])
    return found


def steam(session: Session, *, key: str, library: str, detail: str) -> History:
    """A steam line: the watch listed this finding (key) for the first time.
    The caller checks steam_ids() first, so an ID gets one line however often
    it's listed; its row goes when the game is uninstalled or the item
    changes, and the line keeps what was found."""
    return _add(session, STEAM, library, status_before=None, status_after=None, content_hash="",
                detail=f"ID: {key}\n{detail}")


def purged(session: Session, records: list[tuple]) -> int:
    """Record `gone` for each record about to be purged that matters: each
    of `records` is (path, hash, status, signature, engine). A file that was
    never flagged leaves nothing. Returns how many rows were written."""
    paths = [r[0] for r in records]
    known: set = set()
    for start in range(0, len(paths), 500):   # SQLite's variable limit
        known.update(p for (p,) in session.query(History.path).filter(
            History.path.in_(paths[start:start + 500]), History.event.in_(VERDICT_EVENTS)).distinct())
    written = 0
    for path, digest, status, signature, engine in records:
        if status in FLAGGED or path in known:
            _add(session, GONE, path, status_before=status, status_after=None, content_hash=digest or "",
                 signature=signature, engine=engine)
            written += 1
    return written


# ----------------------------------------------------------------------
# Reading it: `ensign-scan history`, triage's "Past verdicts"
# ----------------------------------------------------------------------

SCHEMA = "ensign.history/1"
EVENTS = (STATUS, FLAGGED_CHANGED, MOVED, COPIED, GONE, DORMANT_CHANGED, STEAM, PACKAGE_MODIFIED,
          PACKAGE_RESTORED, PACKAGE_UNOWNED_NEW)


def as_dict(row: History) -> dict:
    """One event, as JSON gives it. Times are UTC, in ISO 8601."""
    at = row.at
    if at is not None and at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)   # SQLite keeps no zone; Ensign writes UTC
    return {"at": at.isoformat() if at else None, "event": row.event, "path": row.path,
            "other_path": row.other_path, "status_before": row.status_before,
            "status_after": row.status_after, "content_hash": row.content_hash or None,
            "previous_hash": row.previous_hash, "engine": row.engine, "signature": row.signature,
            "detail": row.detail, "resolution": row.resolution,
            "acknowledged": row.acknowledged_at is not None}


def for_path(session: Session, path: str) -> list[History]:
    """This path's events, and moves or copies from it to another path,
    newest first."""
    return (session.query(History)
            .filter(or_(History.path == path, History.other_path == path))
            .order_by(History.at.desc(), History.id.desc()).all())


def between(session: Session, since: datetime | None = None, until: datetime | None = None,
            event: str | None = None, signature: str | None = None) -> list[History]:
    """Events from `since` up to (not including) `until`, newest first."""
    q = session.query(History)
    if since is not None:
        q = q.filter(History.at >= _naive(since))
    if until is not None:
        q = q.filter(History.at < _naive(until))
    if event is not None:
        q = q.filter(History.event == event)
    if signature is not None:
        q = q.filter(History.signature == signature)
    return q.order_by(History.at.desc(), History.id.desc()).all()


def parse_day(text: str, option: str) -> datetime:
    """A YYYY-MM-DD date, as the start of that day in UTC. ValueError, saying
    which option, for anything else."""
    try:
        day = datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValueError(f"{option} takes a date written YYYY-MM-DD (2026-12-31), not {text!r}") from None
    return day.replace(tzinfo=timezone.utc)


def _when(row: History) -> str:
    at = row.at
    if at is None:
        return "(no time)"
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at.strftime("%Y-%m-%d %H:%M UTC")


def _line(row: History, about: str | None = None) -> str:
    """One event on screen, escaped. `about`: the path being shown, so a
    move or copy says which way it went."""
    from .fsutil import shown

    change = ""
    if row.status_before or row.status_after:
        change = f"{row.status_before or 'new'} → {row.status_after or 'record removed'}"
    parts = [f"{_when(row)}  [bold]{shown(row.event)}[/bold]"]
    if change:
        parts.append(shown(change))
    if row.signature:
        parts.append(shown(row.signature) + (f" [dim]({shown(row.engine)})[/dim]" if row.engine else ""))
    line = "  ".join(parts)
    if row.other_path and about is not None and row.other_path == about and row.path != about:
        line += f"\n      [dim]{'moved' if row.event == MOVED else 'copied'} to[/dim] {shown(row.path)}"
    elif row.other_path:
        line += f"\n      [dim]from[/dim] {shown(row.other_path)}"
    elif about is None:
        line += f"\n      {shown(row.path)}"
    if row.event == FLAGGED_CHANGED and row.previous_hash:
        line += (f"\n      [dim]content {shown(row.previous_hash[:16])}… → "
                 f"{shown((row.content_hash or '')[:16])}…[/dim]")
    for text in row.detail.split("\n") if row.detail else ():
        line += f"\n      [dim]{shown(text)}[/dim]"   # shown() writes a line break as \\n
    if row.event == DORMANT_CHANGED:
        if row.acknowledged_at is not None:
            line += f"\n      [dim]{shown(row.resolution or 'acknowledged')}[/dim]"
        else:
            line += f"\n      [yellow]listed until acknowledged[/yellow] [dim]({shown(row.resolution or 'not checked yet')})[/dim]"
    return line


def _counts(rows: list[History]) -> tuple[dict, dict]:
    by_signature: dict[str, int] = {}
    by_path: dict = {}
    for row in rows:
        if row.signature:
            by_signature[row.signature] = by_signature.get(row.signature, 0) + 1
        by_path[row.path] = by_path.get(row.path, 0) + 1
    order = lambda d: dict(sorted(d.items(), key=lambda kv: (-kv[1], str(kv[0]))))  # noqa: E731
    return order(by_signature), order(by_path)


def run(engine, paths: list[str], *, since: datetime | None = None, until: datetime | None = None,
        event: str | None = None, signature: str | None = None, json_out=None) -> int:
    """`history PATH ...` (paths given) or `history` across files. Returns
    the exit code: 1 if the history couldn't be read, else 0. On screen, or
    as JSON written to json_out (nothing else goes there)."""
    import json

    from rich import print

    from .fsutil import print_unwrapped, shown
    from .models import FileRecord

    try:
        with Session(engine) as session:
            if paths:
                found = []
                for p in paths:
                    rows = [r for r in for_path(session, p)
                            if (since is None or _aware(r.at) >= since)
                            and (until is None or _aware(r.at) < until)
                            and (event is None or r.event == event)
                            and (signature is None or r.signature == signature)]
                    known = session.query(FileRecord.id).filter(FileRecord.filepath == p).first() is not None
                    found.append((p, rows, known))
            else:
                rows = between(session, since, until, event, signature)
            from sqlalchemy.orm import make_transient
            for r in (rows if not paths else [x for f in found for x in f[1]]):
                make_transient(r)   # read after the session closes
    except Exception as exc:   # a missing or broken table: said, never shown as "nothing"
        reason = f"{type(exc).__name__}: {exc}".splitlines()[0]
        if json_out is not None:
            json_out.write(json.dumps({"schema": SCHEMA, "error": f"the history couldn't be read: {reason}"},
                                      indent=2) + "\n")
        print_unwrapped(f"[red]✗ The history couldn't be read:[/red] {shown(reason)}")
        return 1

    if paths:
        if json_out is not None:
            json_out.write(json.dumps([{"schema": SCHEMA, "path": p, "has_record": known,
                                        "events": [as_dict(r) for r in rows]}
                                       for p, rows, known in found], indent=2) + "\n")
            return 0
        for p, rows, known in found:
            print(f"\n[bold]History:[/bold] {shown(p)}")
            for r in rows:
                print_unwrapped("  " + _line(r, about=p))
            if not rows:
                if not known:
                    print_unwrapped("  Ensign has no record of this path, and nothing is recorded about it.")
                else:
                    print_unwrapped("  Nothing recorded. The history keeps what happened to files that were "
                                    "flagged (from the version of Ensign that began keeping it, with the hits "
                                    "it knew of then), changes after a long rest, and package checks. So this "
                                    "file hasn't been flagged since; that's all it says, not that it was "
                                    "never flagged before.")
        return 0

    by_signature, by_path = _counts(rows)
    if json_out is not None:
        json_out.write(json.dumps({"schema": SCHEMA, "events": [as_dict(r) for r in rows],
                                   "by_signature": by_signature,
                                   "by_path": {str(k): v for k, v in by_path.items()}}, indent=2) + "\n")
        return 0
    if not rows:
        print("No events recorded for that." if (since or until or event or signature)
              else "No events recorded yet.")
        return 0
    print(f"\n[bold]History:[/bold] {len(rows)} event{'s' if len(rows) != 1 else ''}, newest first")
    for r in rows:
        print_unwrapped("  " + _line(r))
    print("\n[bold]By signature[/bold]")
    for name, n in by_signature.items():
        print_unwrapped(f"  {n:>6}  {shown(name)}")
    if not by_signature:
        print("  (none named)")
    print("\n[bold]By file[/bold]")
    for p, n in by_path.items():
        print_unwrapped(f"  {n:>6}  {shown(p)}")
    return 0


def _aware(at: datetime | None) -> datetime:
    if at is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    return at if at.tzinfo is not None else at.replace(tzinfo=timezone.utc)


def _naive(at: datetime) -> datetime:
    """UTC without a zone, as SQLite keeps Ensign's times."""
    return at.astimezone(timezone.utc).replace(tzinfo=None) if at.tzinfo is not None else at

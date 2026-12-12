"""Per-file status history: what happened to a file, and when.

Only what matters is recorded (docs/Status_History_Design.md):

- status: a file becoming flagged (infected or allowed) or unflagged, and
  any verdict change of a file that was ever flagged;
- flagged-changed: new content in a file that was ever flagged;
- moved / copied: content that was flagged appearing at another path, with
  the earlier path gone (moved) or still there (copied);
- gone: the record of a file that was ever flagged, purged.

Never recorded: a new clean file, a clean file changing and staying clean,
a rescan with the same verdict. On a machine where a hundred thousand
files change in a day, that keeps the history to the size of what was
found, rather than of what moved.

Every function here writes into the caller's session, before the caller
commits: a verdict is saved with its history, or not at all."""

from __future__ import annotations

import os

from sqlalchemy.orm import Session

from .models import ENGINE_CLAMAV, History, ScanStatus

FLAGGED = frozenset({ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value})

STATUS = "status"
FLAGGED_CHANGED = "flagged-changed"
MOVED = "moved"
COPIED = "copied"
GONE = "gone"


def ever_flagged(session: Session, path: str) -> bool:
    """Whether the history has anything about this path."""
    return session.query(History.id).filter(History.path == path).first() is not None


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
            still_there = [p for p in earlier if os.path.lexists(p)]
            return _add(session, COPIED if still_there else MOVED, path,
                        other_path=(still_there or earlier)[0], status_before=None,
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


def purged(session: Session, records: list[tuple]) -> int:
    """Record `gone` for each record about to be purged that matters: each
    of `records` is (path, hash, status, signature, engine). A file that was
    never flagged leaves nothing. Returns how many rows were written."""
    paths = [r[0] for r in records]
    known: set = set()
    for start in range(0, len(paths), 500):   # SQLite's variable limit
        known.update(p for (p,) in session.query(History.path).filter(
            History.path.in_(paths[start:start + 500])).distinct())
    written = 0
    for path, digest, status, signature, engine in records:
        if status in FLAGGED or path in known:
            _add(session, GONE, path, status_before=status, status_after=None, content_hash=digest or "",
                 signature=signature, engine=engine)
            written += 1
    return written

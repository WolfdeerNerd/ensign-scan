"""Files a scan saw change, checked against the package manager
(docs/Status_History_Design.md, "The package manager").

A file whose content changed goes on a list (PackageCheck), in the same
transaction as its record. At the end of the run the whole list is asked
about in one batch (pkgdb.details: who owns each file, then a check of
only those packages), and Ensign hashes each file again so the answer is
about the content it saw (evidence.package_answer):

- differs from what its package installed: a package-modified line;
- matches its package, after a package-modified line: package-restored,
  so a reinstall that puts a modified file back can't erase that it was
  modified;
- matches with no earlier line (an ordinary update), or no package owns
  it: nothing.

Only the package manager's "checked and unchanged" counts as matching.
Anything else (owned but couldn't be compared, no answer, an error, the
content changed again before the check) leaves the file on the list,
tried again next run, and counted with the reason. A file gone before it
could be checked comes off the list and is counted. Without a package
manager nothing goes on the list.
"""
from __future__ import annotations

import logging
import os
from collections import Counter
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from . import history, pkgdb
from .models import History, PackageCheck

__all__ = ["PackageCheck", "Result", "queue", "run"]

log = logging.getLogger(__name__)


def queue(session: Session, path: str, *, hash_before: str | None, hash_after: str | None) -> None:
    """Put a file whose content changed on the list (or replace the content
    it's listed with). Stored hashes only, so a credential file (no hash
    kept) can't be told apart and isn't listed."""
    if not (hash_before and hash_after and hash_before != hash_after):
        return
    if pkgdb.active().name == "none":
        return   # nothing could ever answer; the scan says why (cli._package_section)
    row = session.query(PackageCheck).filter(PackageCheck.path == path).first()
    if row is None:
        session.add(PackageCheck(path=path, content_hash=hash_after))
    else:
        row.content_hash = hash_after


@dataclass
class Result:
    checked: int = 0
    modified: list[History] = field(default_factory=list)
    restored: list[History] = field(default_factory=list)
    unchecked: Counter = field(default_factory=Counter)   # reason -> how many files kept on the list
    gone: int = 0
    failed: str | None = None        # the whole check couldn't run; everything kept
    unavailable: str | None = None   # no package manager, and why


def _answers(paths: list[str]) -> dict[str, pkgdb.Origin]:
    return pkgdb.details(paths)


def _last_package_event(session: Session, path: str) -> str | None:
    row = (session.query(History.event)
           .filter(History.path == path,
                   History.event.in_((history.PACKAGE_MODIFIED, history.PACKAGE_RESTORED)))
           .order_by(History.id.desc()).first())
    return row[0] if row else None


def run(engine) -> Result:
    """Check the list against the package manager; see the module docstring."""
    from . import evidence, longrun

    backend = pkgdb.active()
    result = Result()
    if backend.name == "none":
        result.unavailable = getattr(backend, "reason", "no package manager")
    # The new lines are shown after the commit, so they keep their values.
    with Session(engine, expire_on_commit=False) as session:
        rows = session.query(PackageCheck).order_by(PackageCheck.id).all()
        if not rows:
            return result
        if result.unavailable:
            result.unchecked[f"no package manager ({result.unavailable})"] += len(rows)
            return result
        result.checked = len(rows)
        with longrun.Watch(f"checking {len(rows)} changed file(s) against the package manager"):
            try:
                answers = _answers([r.path for r in rows])
            except Exception as exc:   # a check that fails answers nothing: all kept, said
                log.exception("could not ask the package manager about files that changed")
                result.failed = f"{type(exc).__name__}: {exc}"
                result.unchecked[result.failed] += len(rows)
                return result
            for row in rows:
                _settle(session, row, answers.get(row.path, pkgdb.Origin(pkgdb.UNKNOWN)), result, evidence)
        session.commit()
    return result


def _settle(session: Session, row: PackageCheck, origin: pkgdb.Origin, result: Result, evidence) -> None:
    try:
        os.lstat(row.path)
    except (FileNotFoundError, NotADirectoryError):
        result.gone += 1
        session.delete(row)
        return
    except OSError as exc:   # can't be reached (a folder that can't be entered): not gone, kept
        result.unchecked[f"can't be reached ({exc.strerror or type(exc).__name__})"] += 1
        return
    state = evidence.package_answer(row.path, row.content_hash, origin.state)
    if state == pkgdb.MODIFIED:
        what = ", ".join(origin.reasons) or "differs"
        if origin.is_config:
            what += " (a config file: the package expects it to be edited)"
        result.modified.append(history._add(
            session, history.PACKAGE_MODIFIED, row.path, status_before=None, status_after=None,
            content_hash=row.content_hash, detail=f"differs from what {origin.package} installed: {what}"))
    elif state == pkgdb.FROM_PACKAGE:
        if _last_package_event(session, row.path) == history.PACKAGE_MODIFIED:
            result.restored.append(history._add(
                session, history.PACKAGE_RESTORED, row.path, status_before=None, status_after=None,
                content_hash=row.content_hash, detail=f"matches what {origin.package} installed again"))
    elif state == pkgdb.UNOWNED:
        pass
    else:   # OWNED or UNKNOWN: not an answer about this content; kept for the next run
        if state == pkgdb.OWNED:
            why = f"owned by {origin.package}, but couldn't be compared"
            if origin.reasons:
                why += f" ({', '.join(origin.reasons)})"
        elif origin.state in (pkgdb.FROM_PACKAGE, pkgdb.MODIFIED, pkgdb.OWNED):
            why = "its content changed again before it could be checked, or it can't be read"
        else:
            why = "no answer from the package manager"
        result.unchecked[why] += 1
        return
    session.delete(row)

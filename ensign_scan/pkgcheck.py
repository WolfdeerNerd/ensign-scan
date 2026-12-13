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
  it: nothing;
- a new file (under a scan target that had records before this run) that
  no package owns, in a folder a package owns: package-unowned-new.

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

__all__ = ["PackageCheck", "Result", "queue", "queue_new", "run"]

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


def queue_new(session: Session, path: str, *, hash_after: str | None) -> None:
    """Put a new file on the list. The scanner calls this only under a scan
    target that had records before this run, so a target's first scan
    doesn't list every file in it."""
    if not hash_after or pkgdb.active().name == "none":
        return
    row = session.query(PackageCheck).filter(PackageCheck.path == path).first()
    if row is None:
        session.add(PackageCheck(path=path, content_hash=hash_after, new=True))
    else:
        row.content_hash, row.new = hash_after, True


@dataclass
class Result:
    checked: int = 0
    modified: list[History] = field(default_factory=list)
    restored: list[History] = field(default_factory=list)
    unowned_new: list[History] = field(default_factory=list)
    unchecked: Counter = field(default_factory=Counter)   # reason -> how many files kept on the list
    gone: int = 0
    failed: str | None = None        # the whole check couldn't run; everything kept
    unavailable: str | None = None   # no package manager, and why


def _answers(paths: list[str]) -> dict[str, pkgdb.Origin]:
    return pkgdb.details(paths)


def _folder_answers(folders: list[str]) -> dict[str, str | None]:
    return pkgdb.active().folder_owners(folders)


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
            unowned_new = [row for row in rows
                           if _settle(session, row, answers.get(row.path, pkgdb.Origin(pkgdb.UNKNOWN)),
                                      result, evidence)]
            if unowned_new:
                _settle_new(session, unowned_new, result)
        session.commit()
    return result


def _settle_new(session: Session, rows: list[PackageCheck], result: Result) -> None:
    """New files no package owns: does a package own the folder they're in?
    Only the folder a file is in counts (a file in a new folder answers
    for that folder; ~/x is in a folder no package owns, though /home is)."""
    folders = sorted({os.path.dirname(row.path) for row in rows})
    try:
        owned = _folder_answers(folders)
    except Exception as exc:   # no answer: all kept, said
        log.exception("could not ask the package manager who owns folders")
        why = f"couldn't ask who owns their folders ({type(exc).__name__}: {exc})"
        result.unchecked[why] += len(rows)
        return
    for row in rows:
        folder = os.path.dirname(row.path)
        if folder not in owned:
            result.unchecked[f"no answer for who owns {folder}"] += 1
            continue
        if owned[folder]:
            result.unowned_new.append(history._add(
                session, history.PACKAGE_UNOWNED_NEW, row.path, status_before=None, status_after=None,
                content_hash=row.content_hash,
                detail=f"new, and no package owns it, in {folder}, which {owned[folder]} owns"))
        session.delete(row)


def _settle(session: Session, row: PackageCheck, origin: pkgdb.Origin, result: Result, evidence) -> bool:
    """Settle one file. True: a new file no package owns, left for the folder
    lookup (_settle_new)."""
    try:
        os.lstat(row.path)
    except (FileNotFoundError, NotADirectoryError):
        result.gone += 1
        session.delete(row)
        return False
    except OSError as exc:   # can't be reached (a folder that can't be entered): not gone, kept
        result.unchecked[f"can't be reached ({exc.strerror or type(exc).__name__})"] += 1
        return False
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
        if row.new:
            return True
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
        return False
    session.delete(row)
    return False

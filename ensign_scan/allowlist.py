"""Allowed by you: false positives you have told Ensign to stop flagging.

ClamAV sometimes flags a harmless file. Once you have checked one and are
sure, `ensign-scan --allow PATH` records it as allowed. That is your
judgment, not Ensign's or ClamAV's, so it is kept narrow and in plain view:

- It covers one exact content (the file's SHA-256) flagged by one exact
  signature name. If the file changes, or a different signature hits it,
  it is flagged again. An identical copy elsewhere is covered, since it is
  the same bytes and the same false positive.
- Allowed files are listed in their own section at the end of every run,
  and with --list-allowed. They are never hidden.
- They don't count as infected for alerts or the exit code.
- They are still rescanned when the signatures update, so a false positive
  ClamAV has since fixed simply turns clean.
- --unallow PATH undoes it.

--allow-folder FOLDER --signature NAME does the same for every file under
a folder that one signature flags right now: one confirmation instead of
hundreds. It is a snapshot, with no standing rule for the folder. Each file
gets the allowance above, tied to its own content, so a file that appears
or changes later is flagged again, and the run prints the commands to
allow it once you've checked it. Formats that can run code when a program
loads them (LOADS_CODE_EXTENSIONS) are left out and need their own --allow.

Everything stays in Ensign's own database. ClamAV and its signatures are
not touched, so nothing else using clamd is affected (unlike ClamAV's own
.sfp/.ign2 allow lists, which apply to every program using clamd).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from rich import print
from sqlalchemy import or_
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from .fsutil import open_for_scan, print_unwrapped, sha256_fd, shell_quote, shown
from . import history
from .models import (
    ENGINE_CLAMAV,
    ENGINE_CLAMAV_YARA,
    AllowedFolder,
    Allowance,
    FileRecord,
    ScanStatus,
    path_under,
    utcnow,
)

# File formats that can run code the moment a program loads them: Python
# pickles, and the model checkpoints and saved objects built on pickle.
# --allow-folder never includes these. A signature hit on text is usually
# harmless, the same hit on one of these may not be, and in a batch of
# hundreds of files one of them is easy to miss. Each needs its own
# --allow PATH, where it is the only file on screen.
LOADS_CODE_EXTENSIONS = frozenset({".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib"})


def loads_code(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in LOADS_CODE_EXTENSIONS


def key(digest: str | None, threat: str | None, found_by: str | None) -> tuple[str, str, str]:
    """What an allowance is matched on: (SHA-256, signature, engine).
    "Unknown" when ClamAV named no signature (what --allow saves); an engine
    of None is ClamAV (every hit recorded before 0.10.0)."""
    return (digest or "", threat or "Unknown", found_by or ENGINE_CLAMAV)


def same_engine(column, found_by: str | None):
    """A filter for files.threat_engine == found_by, where NULL is ClamAV."""
    if (found_by or ENGINE_CLAMAV) == ENGINE_CLAMAV:
        return or_(column.is_(None), column == ENGINE_CLAMAV)
    return column == found_by


ENGINE_LABELS = {
    ENGINE_CLAMAV: "ClamAV",
    ENGINE_CLAMAV_YARA: "YARA, with Ensign's translation of a ClamAV signature (the sweep)",
}


def engine_label(found_by: str | None) -> str:
    return ENGINE_LABELS.get(found_by or ENGINE_CLAMAV, found_by or ENGINE_CLAMAV)


def signature_text(threat: str, found_by: str | None) -> str:
    """A signature as listings show it: with its engine, unless ClamAV's.
    Both come from the database: callers escape it (shown) like any name."""
    if (found_by or ENGINE_CLAMAV) == ENGINE_CLAMAV:
        return threat
    return f"{threat} ({found_by})"


def allowed_keys(engine: Engine) -> set[tuple[str, str, str]]:
    """Every (SHA-256, signature, engine) you have allowed: an allowance
    covers the engine that flagged the file, and no other."""
    with Session(engine) as session:
        return {(h, t, e) for h, t, e in session.query(
            Allowance.file_hash, Allowance.threat_name, Allowance.engine)}


@dataclass
class _Candidate:
    path: str
    digest: str
    # (signature, engine): every one found in this content that you haven't
    # allowed yet. A file counts as allowed only when all of them are.
    threats: list[tuple[str, str]]

    @property
    def engines(self) -> set[str]:
        return {found_by for _threat, found_by in self.threats}


def _signatures(session: Session, records) -> dict[int, list[tuple[str, str]]]:
    from .findings import signatures   # findings imports this module lazily; no cycle
    return signatures(session, records)


def _settle(session: Session, digests) -> int:
    """Bring every flagged record of this content in line with the
    allowances: allowed when every signature found in it is, else infected
    and named by one that isn't. A record ClamAV didn't scan all of
    (clamd.partly_scanned) is not fully scanned instead of allowed: the
    rest of it was never checked. Findings follow. Returns how many records
    are allowed now. The caller commits."""
    from .clamd import partly_scanned
    from .findings import ALLOWED, GONE, OPEN   # findings imports this module lazily; no cycle
    from .models import Finding
    digests = sorted(set(digests))
    if not digests or _PROTECTED:   # root's records are evidence only
        return 0
    keys = allowed_keys_in(session, digests)
    records = []
    for start in range(0, len(digests), 500):   # see reconcile: SQLite's variable limit
        records += session.query(FileRecord).filter(
            FileRecord.file_hash.in_(digests[start:start + 500]),
            FileRecord.scan_status.in_((ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value,
                                        ScanStatus.INCOMPLETE.value))).all()
    # Not fully scanned with matches in it (every one allowed, when it was
    # settled last): only those with findings. One with none is a limits
    # alert alone, and has no signature to settle.
    with_findings = {row[0] for row in session.query(Finding.file_id).filter(
        Finding.file_id.in_([r.id for r in records if r.scan_status == ScanStatus.INCOMPLETE.value]),
        Finding.state != GONE)} if records else set()
    records = [r for r in records if r.scan_status != ScanStatus.INCOMPLETE.value or r.id in with_findings]
    sigs = _signatures(session, records)
    allowed = 0
    for record in records:
        before = record.scan_status
        threat = (record.threat_name, record.threat_engine)
        still = [s for s in sigs[record.id] if key(record.file_hash, *s) not in keys]
        if still:
            record.scan_status = ScanStatus.INFECTED.value
            if (record.threat_name or "Unknown", record.threat_engine or ENGINE_CLAMAV) not in still:
                record.threat_name, found_by = still[0]
                record.threat_engine = None if found_by == ENGINE_CLAMAV else found_by
        elif partly_scanned(record.scan_result or "") is not None:
            record.scan_status = ScanStatus.INCOMPLETE.value
        else:
            record.scan_status = ScanStatus.ALLOWED.value
            allowed += 1
        if record.scan_status != before:   # saved with the caller's commit, or not at all
            history.observe(session, record.filepath, created=False, status_before=before,
                            status_after=record.scan_status, hash_before=record.file_hash,
                            hash_after=record.file_hash, signature=record.threat_name or threat[0],
                            engine=record.threat_engine if record.threat_name else threat[1])
        for found in session.query(Finding).filter(Finding.file_id == record.id,
                                                   Finding.state != GONE):
            found.state = ALLOWED if key(found.content_hash, found.signature, found.engine) in keys \
                else OPEN
    return allowed


def _count_allowed(session: Session, digests) -> int:
    """How many records of these contents are allowed."""
    digests = sorted(set(digests))
    return sum(session.query(FileRecord).filter(
        FileRecord.file_hash.in_(digests[i:i + 500]),
        FileRecord.scan_status == ScanStatus.ALLOWED.value).count()
        for i in range(0, len(digests), 500))


def allowed_keys_in(session: Session, digests) -> set[tuple[str, str, str]]:
    """The allowances for these contents, read in `session` (it may hold
    allowances not committed yet)."""
    digests = list(digests)
    keys: set[tuple[str, str, str]] = set()
    for start in range(0, len(digests), 500):   # see reconcile: SQLite's variable limit
        keys |= {(h, t, e) for h, t, e in session.query(
            Allowance.file_hash, Allowance.threat_name, Allowance.engine).filter(
            Allowance.file_hash.in_(digests[start:start + 500]))}
    return keys


def orphaned(engine: Engine) -> set[int]:
    """Ids of records marked allowed whose allowance is gone: they count as
    infected. Read-only, for the listings, which can run alongside a scan
    and never write; reconcile() is what updates the records."""
    keys = allowed_keys(engine)
    with Session(engine) as session:
        rows = session.query(FileRecord.id, FileRecord.file_hash, FileRecord.threat_name,
                             FileRecord.threat_engine).filter(
            FileRecord.scan_status == ScanStatus.ALLOWED.value).all()
        sigs = _signatures(session, rows)
        # Allowed means every signature found in it is: one that isn't
        # (an allowance undone, or a second signature) makes it infected.
        return {row.id for row in rows
                if any(key(row.file_hash, *s) not in keys for s in sigs[row.id])}


def reconcile(engine: Engine) -> int:
    """Flag again every file recorded as allowed whose allowance is gone.
    Returns how many.

    An unchanged allowed file isn't sent to ClamAV again (like a clean
    one), so its record must follow the allowances by itself. --unallow
    does that in the same database; in protected mode the allowances are
    root's (protect.py) and root never writes your database, so your runs
    do it here, at the start. It also turns back a record that says
    "allowed" with no allowance behind it at all."""
    ids = sorted(orphaned(engine))
    if not ids:
        return 0
    with Session(engine) as session:
        # In chunks: one "IN (...)" with every id would hit SQLite's limit on
        # variables if something planted tens of thousands of such records.
        digests: set[str] = set()
        for start in range(0, len(ids), 500):
            digests |= {h for (h,) in session.query(FileRecord.file_hash).filter(
                FileRecord.id.in_(ids[start:start + 500]))}
        _settle(session, digests)   # infected again, named by a signature that isn't allowed
        session.commit()
    return len(ids)


def _candidate(engine: Engine, path: str) -> _Candidate | str:
    """What --allow would allow for `path`, or why it can't: plain text,
    escaped where it's printed (shown()), once."""
    with Session(engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == path).first()
        if record is None:
            if _PROTECTED:
                return ("Root has no record of this file. Scan it with sudo first: "
                        "sudo ensign-scan " + shell_quote(path))
            return "Ensign has no record of this file. Scan it first."
        if record.scan_status == ScanStatus.ALLOWED.value and not _PROTECTED:
            return "This file is already allowed."
        if record.scan_status not in _flagged_statuses():
            return (f"Only flagged files can be allowed; this one is recorded as "
                    f"'{record.scan_status}'" + (" in root's last scan of it." if _PROTECTED else "."))
        stored = record.file_hash
        threats = _signatures(session, [record])[record.id]
    # Hash it again now: only the exact bytes that were flagged can be
    # allowed, never whatever the file has become since.
    try:
        fd, _st = open_for_scan(Path(path))
    except OSError as exc:   # the reason only: the path is the file's own name, shown above it
        why = exc.strerror or "it isn't a regular, non-empty file now"
        return f"Ensign can't open this file to check it: {why}."
    try:
        digest = sha256_fd(fd)
    except OSError as exc:   # opened, but a read failed (a disk error, say): refused, with the reason
        return f"Ensign couldn't read this file to check it: {exc.strerror or exc}."
    finally:
        os.close(fd)
    if digest != stored:
        return ("This file has changed since it was scanned, so it isn't the content that was "
                "flagged. Scan it again first" + (" (with sudo)." if _PROTECTED else "."))
    done = allowed_keys(engine)
    threats = [t for t in threats if key(digest, *t) not in done]
    if not threats:
        return "This file is already allowed."
    return _Candidate(path, digest, threats)


def _record(session: Session, found: _Candidate) -> int:
    """Save an allowance for each of `found`'s signatures, and settle every
    file with that content: allowed if every signature found in it is now.
    Returns how many files are allowed (or, in protected mode, have that
    content). The caller commits."""
    for threat, found_by in found.threats:
        exists = session.query(Allowance).filter(
            Allowance.file_hash == found.digest, Allowance.threat_name == threat,
            Allowance.engine == found_by).first()
        if exists is None:
            session.add(Allowance(file_hash=found.digest, threat_name=threat, engine=found_by,
                                  filepath=found.path, allowed_at=utcnow()))
    session.flush()
    if _PROTECTED:   # root's records are evidence only; the user's runs mark their own
        return session.query(FileRecord).filter(
            FileRecord.file_hash == found.digest,
            FileRecord.scan_status.in_(_flagged_statuses())).count()
    return _settle(session, {found.digest})


def allow(engine: Engine, path: str, confirm) -> bool:
    """Allow one flagged file. `confirm(prompt) -> bool` asks you to confirm.
    Returns True if it was allowed."""
    found = _candidate(engine, path)
    if isinstance(found, str):
        print_unwrapped(f"[yellow]Not allowed:[/yellow] {shown(path)}\n  {shown(found)}")
        return False
    print_unwrapped(f"\n  File:      {shown(found.path)}")
    if len(found.threats) == 1:
        threat, found_by = found.threats[0]
        print(f"  Signature: {shown(threat)}")
        print(f"  Found by:  {shown(engine_label(found_by))}")
    else:
        print(f"  Signatures: {len(found.threats)}, all found in this content:")
        for threat, found_by in found.threats:
            print(f"    {shown(signature_text(threat, found_by))}")
    print(f"  SHA-256:   {shown(found.digest)}")
    these = "this exact signature" if len(found.threats) == 1 else "each of these signatures"
    print(f"  Allowing tells Ensign this is a false positive: it stops counting this exact "
          f"content, flagged by {these}, as infected. If the file changes, or another "
          f"signature or another engine flags it, it's flagged again. Only allow a file "
          f"you've checked.")
    if not confirm("  Allow it? [y/N] "):
        print("  Not allowed.")
        return False
    with Session(engine) as session:
        marked = _record(session, found)
        partly = 0 if _PROTECTED else session.query(FileRecord).filter(
            FileRecord.file_hash == found.digest,
            FileRecord.scan_status == ScanStatus.INCOMPLETE.value).count()
        session.commit()
    others = marked + partly - 1
    also = f" (and {others} identical {'copy' if others == 1 else 'copies'} elsewhere)" if others > 0 else ""
    print_unwrapped(f"[green]  Allowed{also}.[/green] Undo with: {_command('--unallow', found.path)}")
    _say_partly(partly, marked + partly)
    if _PROTECTED:
        print("  Your next run (as yourself) marks it allowed. Root's own runs keep flagging it.")
    return True


def _say_partly(partly: int, of: int) -> None:
    """Say that `partly` of the `of` files just allowed stay not fully
    scanned (_settle)."""
    if not partly:
        return
    which = "It stays" if of == 1 else f"{partly} of them stay"
    print(f"  [yellow]{which} not fully scanned:[/yellow] ClamAV didn't check all of "
          f"{'it' if partly == 1 else 'them'}, and allowing covers only what it found. "
          f"{'It is' if partly == 1 else 'They are'} listed under NOT FULLY SCANNED after each scan.")


def unallow(engine: Engine, path: str) -> bool:
    """Undo --allow for the content at `path` (or allowed from there, if
    the file has since gone). Its copies are flagged as infected again."""
    with Session(engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == path).first()
        keys = set()
        if record is not None and record.scan_status in (ScanStatus.INFECTED.value,
                                                         ScanStatus.ALLOWED.value,
                                                         ScanStatus.INCOMPLETE.value):
            # Every signature you allowed in the content at `path` (root's
            # record says what that is in protected mode; the allowance may
            # have been made for a copy of it somewhere else).
            done = allowed_keys(engine)
            keys |= {key(record.file_hash, *s) for s in _signatures(session, [record])[record.id]
                     if key(record.file_hash, *s) in done}
        for row in session.query(Allowance).filter(Allowance.filepath == path):
            keys.add((row.file_hash, row.threat_name, row.engine))
        if not keys:
            print_unwrapped(f"[yellow]Nothing to undo:[/yellow] {shown(path)} isn't allowed.")
            return False
        digests = {digest for digest, _t, _e in keys}
        before = 0 if _PROTECTED else _count_allowed(session, digests)
        for digest, threat, found_by in keys:
            session.query(Allowance).filter(
                Allowance.file_hash == digest, Allowance.threat_name == threat,
                Allowance.engine == found_by).delete()
        flagged = before - _settle(session, digests)
        session.commit()
    if _PROTECTED:
        print_unwrapped(f"[yellow]No longer allowed:[/yellow] {shown(path)}. Your next run flags "
                        f"it as infected again.")
    else:
        print_unwrapped(f"[yellow]No longer allowed:[/yellow] {shown(path)} "
                        f"({flagged} file{'s' if flagged != 1 else ''} flagged as infected again).")
    return True


# ----------------------------------------------------------------------
# Allowing a folder's flagged files in one go
# ----------------------------------------------------------------------

def _folder_text(folder: str) -> str:
    return folder.rstrip("/") or "/"


# How the commands in this module's messages are spelled, and whether it is
# working on a protected user's decisions (sudo ensign-scan --protected, see
# protect.py and db.make_protected_writer). In that mode the file records
# are root's own, read through a view: they are the evidence that a file was
# flagged, and are never changed. Set once by the command line.
_COMMAND = "sudo ensign-scan" if os.geteuid() == 0 else "ensign-scan"   # changes decisions
# Hints for commands that only read (list infected, list allowed): never
# with --protected, which goes only with commands that change decisions.
_READ = "sudo ensign-scan" if os.geteuid() == 0 else "ensign-scan"
_READ_ONLY = frozenset({"--list-infected", "--list-allowed", "--list-allowed-all"})
_PROTECTED = False


def use_protected_decisions() -> None:
    """sudo ... --protected: write the user's protected decisions, with
    root's records as the evidence."""
    global _PROTECTED
    show_protected_commands()
    _PROTECTED = True


def show_protected_commands() -> None:
    """A protected user's own runs: they read their own records, but can't
    change decisions, so the commands they're shown need sudo --protected."""
    global _COMMAND
    _COMMAND = "sudo ensign-scan --protected"


def _cmd() -> str:
    """How a hint that changes decisions starts."""
    from .commands import config_part
    return _COMMAND + config_part()


def _read() -> str:
    """How a hint that only reads starts."""
    from .commands import config_part
    return _READ + config_part()


def _command(option: str, *words: str) -> str:
    """An ensign-scan command you can paste, in the command form ("allow
    PATH", commands.py): every argument shell-quoted."""
    from .commands import shown_as
    start = _read() if option in _READ_ONLY else _cmd()
    return shown(f"{start} {shown_as(option)} " + " ".join(shell_quote(w) for w in words))


def _flagged_statuses() -> tuple[str, ...]:
    # Root's own records: a file root allowed for itself was still flagged.
    if _PROTECTED:
        return (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value)
    return (ScanStatus.INFECTED.value,)


def _flagged_under(session: Session, folder: str) -> list[tuple[str, str, str, str]]:
    """(path, signature, stored SHA-256, engine) for every signature found
    in every infected file inside `folder`: a file with two is listed twice."""
    rows = session.query(FileRecord.id, FileRecord.filepath, FileRecord.threat_name,
                         FileRecord.file_hash, FileRecord.threat_engine).filter(
        FileRecord.scan_status.in_(_flagged_statuses()),
        path_under(FileRecord.filepath, folder)).all()
    sigs = _signatures(session, rows)
    return sorted((row.filepath, threat, row.file_hash, found_by)
                  for row in rows for threat, found_by in sigs[row.id])


def _print_some(paths: list[str], top: int, icon: str = "○") -> None:
    for path in paths[:top]:
        print_unwrapped(f"    [cyan]{icon}[/cyan] {shown(path)}")
    if len(paths) > top:
        print(f"    … and {len(paths) - top} more")


def allow_folder(engine: Engine, folder: str, signature: str | None, confirm, top: int = 10) -> int:
    """Allow every file under `folder` that `signature` flags right now.
    Asks once, after showing what would be allowed and what is left out.
    Returns how many files under the folder were allowed."""
    folder = _folder_text(folder)
    if os.path.lexists(folder) and not os.path.isdir(folder):
        print_unwrapped(f"[yellow]Not allowed:[/yellow] {shown(folder)} is a file, and allow-folder "
                        f"takes a folder. To allow one file: {_command('--allow', folder)}")
        return 0
    with Session(engine) as session:
        flagged = _flagged_under(session, folder)
    if _PROTECTED:
        # Root's records still say infected for what your decisions already
        # allow (root's runs keep flagging it): leave those out, as your own
        # records would (they say allowed).
        done = allowed_keys(engine)
        still = [f for f in flagged if key(f[2], f[1], f[3]) not in done]
        if flagged and not still:
            print_unwrapped(f"[yellow]Nothing to allow:[/yellow] everything flagged under "
                            f"{shown(folder)} is already allowed.")
            return 0
        flagged = still
    if not flagged:
        print_unwrapped(f"[yellow]Nothing to allow:[/yellow] no file under {shown(folder)} is "
                        f"recorded as infected. Scan it first" + (" with sudo." if _PROTECTED else "."))
        return 0
    by_signature: dict[str, list[str]] = {}
    stored_hash: dict[str, str] = {}
    for path, threat, digest, _found_by in flagged:
        by_signature.setdefault(threat, []).append(path)
        stored_hash[path] = digest
    if signature not in by_signature:
        if signature is None:
            print_unwrapped(f"[yellow]Not allowed:[/yellow] say which signature to allow under "
                            f"{shown(folder)} with --signature NAME.")
        else:
            print_unwrapped(f"[yellow]Nothing to allow:[/yellow] no file under {shown(folder)} is "
                            f"flagged by {shown(signature)} right now.")
        print("  Flagged there now:")
        for threat, paths in sorted(by_signature.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            print(f"    {shown(threat)}  ({len(paths)} file{'s' if len(paths) != 1 else ''})")
        return 0

    paths = by_signature[signature]
    code = [p for p in paths if loads_code(p)]
    rest = [p for p in paths if not loads_code(p)]
    if rest:
        print(f"\n  Checking {len(rest)} file{'s' if len(rest) != 1 else ''} again "
              f"(each one is hashed, so large files take a while)…")
    # An allowance goes by content, so allowing a file would also cover a
    # left-out file holding the very same bytes. Such a file is held back
    # with it, so "left out" always means "still infected". The hashes come
    # from the query above: asking for them again with one "IN (...)" over
    # every left-out path would exceed SQLite's limit on a large folder.
    code_hashes = {stored_hash[p] for p in code}
    ready: list[_Candidate] = []
    not_ready: list[tuple[str, str]] = []
    for path in rest:
        found = _candidate(engine, path)
        if not isinstance(found, str):
            # Only this signature: one the file also has stays flagged.
            found.threats = [t for t in found.threats if t[0] == signature]
            if not found.threats:
                found = "This file is already allowed for this signature."
        if isinstance(found, str):
            not_ready.append((path, found))
        elif found.digest in code_hashes:
            not_ready.append((path, "Its content is identical to a left-out file above. "
                                    "Allow that one by itself first."))
        else:
            ready.append(found)

    print_unwrapped(f"\n  Folder:    {shown(folder)}")
    print(f"  Signature: {shown(signature)}")
    if ready:
        print(f"  To allow:  {len(ready)} file{'s' if len(ready) != 1 else ''}")
        engines: dict[str, int] = {}
        for c in ready:
            for found_by in c.engines:
                engines[found_by] = engines.get(found_by, 0) + 1
        if len(engines) > 1 or ENGINE_CLAMAV not in engines:
            # Each engine's hits get their own allowance: say whose these are.
            print("  Found by:  " + ", ".join(f"{shown(engine_label(e))} ({n})"
                                             for e, n in sorted(engines.items())))
        _print_some([c.path for c in ready], top)
    if code:
        print(f"  Left out:  {len(code)} file{'s' if len(code) != 1 else ''} in a format that can "
              f"run code when a program loads it ({', '.join(sorted(LOADS_CODE_EXTENSIONS))}). "
              f"These stay infected. If you've checked one, allow it by itself: "
              f"{shown(_cmd())} allow PATH")
        _print_some(code, top, "!")
    if not_ready:
        print(f"  Left out:  {len(not_ready)} file{'s' if len(not_ready) != 1 else ''} Ensign "
              f"couldn't confirm. These stay infected.")
        for path, why in not_ready[:top]:
            print_unwrapped(f"    [yellow]![/yellow] {shown(path)}\n      {shown(why)}")
        if len(not_ready) > top:
            print(f"    … and {len(not_ready) - top} more")
    if not ready:
        print("  Nothing was allowed.")
        return 0
    print("  Allowing tells Ensign these are false positives: it stops counting each file's exact "
          "content, flagged by this exact signature, as infected. Nothing is allowed for being "
          "in this folder: a file that appears here later, or one of these once it changes, is "
          "flagged again. Only allow files you've checked.")
    count = f"these {len(ready)} files" if len(ready) != 1 else "this file"
    if not confirm(f"  Allow {count}? [y/N] "):
        print("  Not allowed.")
        return 0

    inside = {c.path for c in ready}
    with Session(engine) as session:
        for c in ready:
            _record(session, c)
        marked = _count_allowed(session, {c.digest for c in ready})
        paths = sorted(inside)
        still, partly = (0, 0) if _PROTECTED else (sum(session.query(FileRecord).filter(
            FileRecord.filepath.in_(paths[i:i + 500]),
            FileRecord.scan_status == status.value).count()
            for i in range(0, len(paths), 500)) for status in (ScanStatus.INFECTED, ScanStatus.INCOMPLETE))
        now = utcnow()
        # Remembered per engine, like the allowances: a later file there is
        # "new for this folder" only when the same engine flags it.
        for found_by in sorted({e for c in ready for e in c.engines}):
            row = session.query(AllowedFolder).filter(
                AllowedFolder.folder == folder, AllowedFolder.threat_name == signature,
                AllowedFolder.engine == found_by).first()
            if row is None:
                session.add(AllowedFolder(folder=folder, threat_name=signature, engine=found_by,
                                          allowed_at=now, last_allowed_at=now))
            else:
                row.last_allowed_at = now
        session.commit()
    others = marked - (len(inside) - still - partly)
    also = f" (and {others} identical {'copy' if others == 1 else 'copies'} elsewhere)" if others > 0 else ""
    print_unwrapped(f"[green]  Allowed {shown(signature)} in {len(inside)} "
                    f"file{'s' if len(inside) != 1 else ''}{also}.[/green] "
                    f"Undo with: {_command('--unallow-folder', folder, '--signature', signature)}")
    if still:
        print(f"  [yellow]{still} of them stay infected:[/yellow] another signature flags "
              f"{'it' if still == 1 else 'them'} too. See {shown(_read())} list infected.")
    _say_partly(partly, len(inside))
    if _PROTECTED:
        print("  Your next run (as yourself) marks them allowed. Root's own runs keep flagging them.")
    return len(inside)


def unallow_folder(engine: Engine, folder: str, signature: str) -> bool:
    """Undo --allow-folder: everything allowed for `signature` under
    `folder`, or allowed from there (and its identical copies), is flagged
    as infected again, and the folder is forgotten."""
    folder = _folder_text(folder)
    with Session(engine) as session:
        # The folder itself, and any folder inside it you allowed for the
        # same signature: its files are flagged again below, so it must not
        # stay listed, or report them later as "new".
        remembered = session.query(AllowedFolder).filter(
            AllowedFolder.threat_name == signature,
            or_(AllowedFolder.folder == folder, path_under(AllowedFolder.folder, folder)),
        ).delete(synchronize_session=False)
        # (content, engine) pairs: every engine's allowance for this
        # signature, on content that's in the folder now...
        here = set() if _PROTECTED else {h for (h,) in session.query(FileRecord.file_hash).filter(
            FileRecord.scan_status.in_((ScanStatus.ALLOWED.value, ScanStatus.INFECTED.value)),
            path_under(FileRecord.filepath, folder))}
        digests = {(h, e) for h, t, e in allowed_keys_in(session, here) if t == signature}
        # ...and content that was allowed from this folder and has since
        # changed or gone: its allowance may still cover a copy elsewhere.
        digests |= {(h, e) for h, e in session.query(Allowance.file_hash, Allowance.engine).filter(
            Allowance.threat_name == signature, path_under(Allowance.filepath, folder))}
        if not remembered and not digests:
            print_unwrapped(f"[yellow]Nothing to undo:[/yellow] nothing under {shown(folder)} is "
                            f"allowed for {shown(signature)}.")
            return False
        contents = {digest for digest, _e in digests}
        before = 0 if _PROTECTED else _count_allowed(session, contents)
        for digest, found_by in digests:
            session.query(Allowance).filter(
                Allowance.file_hash == digest, Allowance.threat_name == signature,
                Allowance.engine == found_by).delete()
        flagged = before - _settle(session, contents)
        session.commit()
    if _PROTECTED:
        print_unwrapped(f"[yellow]No longer allowed:[/yellow] {shown(signature)} under "
                        f"{shown(folder)}. Your next run flags those files as infected again.")
    else:
        print_unwrapped(f"[yellow]No longer allowed:[/yellow] {shown(signature)} under {shown(folder)} "
                        f"({flagged} file{'s' if flagged != 1 else ''} flagged as infected again).")
    return True


def new_in_allowed_folders(engine: Engine, paths: list[str] | None = None, top: int = 5) -> int:
    """The end-of-run section for folders you ran --allow-folder on: files
    there that the same signature flags and that aren't allowed, because
    they are new or have changed since. They are infected like any other
    (and already listed as such); this adds the commands for allowing them.
    Ensign runs neither. Returns how many files it listed."""
    from .reports import _scope_filter  # reports doesn't import this module; no cycle
    scope = _scope_filter(paths)
    groups: list[tuple[str, str, list[str]]] = []
    with Session(engine) as session:
        folders = session.query(AllowedFolder.folder, AllowedFolder.threat_name,
                                AllowedFolder.engine).all()
        keys = allowed_keys(engine) if folders else set()
        seen: set[str] = set()
        # Deepest folder first, so a file is listed once, under the most
        # specific folder you allowed.
        for folder, threat, found_by in sorted(folders, key=lambda r: (-len(r[0]), r[0], r[1], r[2])):
            query = session.query(FileRecord.id, FileRecord.filepath, FileRecord.file_hash,
                                  FileRecord.threat_name, FileRecord.threat_engine).filter(
                FileRecord.scan_status == ScanStatus.INFECTED.value,
                path_under(FileRecord.filepath, folder))
            if scope is not None:
                query = query.filter(scope)
            rows = query.all()
            sigs = _signatures(session, rows)
            # Flagged by this signature, in content it isn't allowed for.
            pair = (threat, found_by or ENGINE_CLAMAV)
            found = sorted({row.filepath for row in rows if pair in sigs[row.id]
                            and key(row.file_hash, *pair) not in keys} - seen)
            if found:
                seen.update(found)
                groups.append((folder, threat, found))
    if not groups:
        return 0
    total = sum(len(found) for _f, _t, found in groups)
    print(f"\n[bold]=== NEW IN FOLDERS YOU ALLOWED ({total} file{'s' if total != 1 else ''}) ===[/bold]")
    print("Flagged by a signature you allowed in the same folder before, but these files are new "
          "or have changed since, so they count as infected. Check them first. Ensign runs "
          "neither command for you.")
    for folder, threat, found in sorted(groups):
        print_unwrapped(f"\n  Folder: {shown(folder)}")
        print(f"  Signature: {shown(threat)}  ({len(found)} file{'s' if len(found) != 1 else ''})")
        _print_some(found, top, "!")
        code = sum(1 for p in found if loads_code(p))
        if code < len(found):
            print_unwrapped(f"    Allow them all: {_command('--allow-folder', folder, '--signature', threat)}")
        print_unwrapped(f"    Allow one:      {_command('--allow', found[0])}")
        if code:
            print(f"    {code} of these can run code when a program loads "
                  f"{'it' if code == 1 else 'them'}; allow-folder leaves "
                  f"{'it' if code == 1 else 'them'} out, so allow each with {shown(_cmd())} allow PATH.")
    return total


def _under(path: str, folder: str) -> bool:
    folder = _folder_text(folder)
    return path == folder or path.startswith(folder.rstrip("/") + "/")


# The allowed listings nest by four spaces a level: a folder or file, then
# what's under it (signatures, the hash), then -- with --list-allowed-all --
# a folder's files and theirs.
_L1, _L2, _L3 = " " * 2, " " * 6, " " * 10


def _gather(engine: Engine) -> tuple[dict, dict, dict]:
    """Everything allowed, arranged for the listings.

    folders: folder -> {"signatures": [(name, first, last, files now, still infected)],
             "infected": files there infected now and not allowed,
             "files": {path: {"hash", "signatures": [(name, date)], "still"}} covered by it}
    files:   path -> {"hash", "signatures", "still"}, for signatures no folder covers
    gone:    (path, hash) -> {"hash", "signatures"}, allowed content with no
             tracked file now, under the path it had when allowed
    "still" is every signature found in the file now that isn't allowed:
    while there is one, the file counts as infected.
    A file allowed under one signature by a folder and under another on its
    own appears in both places, each with its own signatures.
    """
    flagged = (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value)
    with Session(engine) as session:
        allowances = session.query(Allowance).all()
        keys = {(a.file_hash, a.threat_name, a.engine) for a in allowances}

        def unallowed(row, sigs) -> list[tuple[str, str]]:
            return [s for s in sigs[row.id] if key(row.file_hash, *s) not in keys]

        folder_rows = session.query(AllowedFolder).order_by(AllowedFolder.folder,
                                                            AllowedFolder.threat_name).all()
        folders: dict[str, dict] = {}
        for f in folder_rows:
            entry = folders.setdefault(f.folder, {"signatures": [], "infected": 0, "files": {}})
            # Counted from the allowances, not the files' status: a file another
            # signature also flags stays infected, but this one is still allowed
            # in it. Counting only fully allowed files read "0 files allowed" for
            # a folder where every file had a second signature.
            under = session.query(FileRecord.id, FileRecord.file_hash, FileRecord.threat_name,
                                  FileRecord.threat_engine).filter(
                FileRecord.scan_status.in_(flagged),
                path_under(FileRecord.filepath, f.folder)).all()
            sigs = _signatures(session, under)
            pair = (f.threat_name, f.engine or ENGINE_CLAMAV)
            covered = [row for row in under
                       if pair in sigs[row.id] and key(row.file_hash, *pair) in keys]
            still = sum(1 for row in covered if unallowed(row, sigs))
            entry["signatures"].append((signature_text(f.threat_name, f.engine), f.allowed_at,
                                        f.last_allowed_at, len(covered), still))
        for folder, entry in folders.items():
            # Flagged now and not allowed: a new or changed file in a folder you trusted.
            entry["infected"] = session.query(FileRecord).filter(
                FileRecord.scan_status == ScanStatus.INFECTED.value,
                path_under(FileRecord.filepath, folder)).count()
        # Every tracked file with allowed content, whatever its status now: one
        # flagged since by a new signature is still that content, on disk.
        hashes = {a.file_hash for a in allowances}
        rows = [row for row in session.query(FileRecord.id, FileRecord.filepath,
                                             FileRecord.file_hash, FileRecord.threat_name,
                                             FileRecord.threat_engine, FileRecord.scan_status)
                if row.file_hash in hashes]
        tracked = [(row.filepath, row.file_hash) for row in rows]
        flagged_rows = [row for row in rows if row.scan_status in flagged]
        sigs = _signatures(session, flagged_rows)
        still_of = {row.filepath: unallowed(row, sigs) for row in flagged_rows}

    rules = [(f.folder, f.threat_name, f.engine) for f in folder_rows]

    def covering(path: str, threat: str, found_by: str) -> str | None:
        """The innermost allowed folder that covers this file for this signature and engine."""
        found = [folder for folder, t, e in rules if t == threat and e == found_by and _under(path, folder)]
        return max(found, key=len) if found else None

    # Every signature allowed on a file's content, found by its hash.
    paths_of: dict[str, list[str]] = {}
    for path, digest in tracked:
        paths_of.setdefault(digest, []).append(path)
    files: dict[str, dict] = {}
    for a in sorted(allowances, key=lambda a: a.threat_name):
        for path in paths_of.get(a.file_hash, []):
            folder = covering(path, a.threat_name, a.engine)
            into = folders[folder]["files"] if folder else files
            into.setdefault(path, {"hash": a.file_hash, "signatures": [],
                                   "still": [signature_text(*s) for s in still_of.get(path, [])]}
                            )["signatures"].append((signature_text(a.threat_name, a.engine), a.allowed_at))
    gone: dict[tuple[str, str], dict] = {}
    for a in allowances:
        if a.file_hash in paths_of or covering(a.filepath, a.threat_name, a.engine):
            continue
        gone.setdefault((a.filepath, a.file_hash), {"hash": a.file_hash, "signatures": []})[
            "signatures"].append((signature_text(a.threat_name, a.engine), a.allowed_at))
    return folders, files, gone


def _print_file(path: str, entry: dict, indent: str, inner: str) -> None:
    print_unwrapped(f"\n{indent}File: {shown(path)}")
    width = max(len(shown(t)) for t, _ in entry["signatures"])
    for threat, at in sorted(entry["signatures"], key=lambda s: s[0]):
        print(f"{inner}{shown(threat):<{width}}  allowed {at:%Y-%m-%d}")
    print(f"{inner}SHA-256: {shown(entry['hash'])}")
    if entry.get("still"):
        names = ", ".join(shown(t) for t in sorted(entry["still"]))
        one = len(entry["still"]) == 1
        print_unwrapped(f"{inner}[red]Still infected:[/red] also flagged by {names}, "
                        f"which {'isn' if one else 'aren'}'t allowed")
    from .personal import list_warning
    from .reports import personal_block
    personal_block(list_warning(path), len(inner))


def _print_folders(folders: dict, expand: bool) -> None:
    print(f"\n[bold]=== FOLDERS YOU ALLOWED ({len(folders)}) ===[/bold]")
    print("A folder allows nothing by itself: each file in it is allowed by its own content. "
          f"Undo one with {shown(_cmd())} unallow-folder FOLDER --signature NAME.")
    for folder, entry in folders.items():
        print_unwrapped(f"\n{_L1}Folder: {shown(folder)}")
        width = max(len(shown(t)) for t, *_ in entry["signatures"])
        for threat, first, last, now_allowed, still in entry["signatures"]:
            again = f", last run {last:%Y-%m-%d}" if last.date() != first.date() else ""
            plural = "s" if now_allowed != 1 else ""
            infected = f" · [red]{still} still infected by another signature[/red]" if still else ""
            print(f"{_L2}{shown(threat):<{width}}  {now_allowed} file{plural} allowed{infected} · "
                  f"since {first:%Y-%m-%d}{again}")
        if entry["infected"]:
            n = entry["infected"]
            print_unwrapped(f"{_L2}[red]●[/red] {n} file{'s' if n != 1 else ''} here "
                            f"{'are' if n != 1 else 'is'} infected now and not allowed: "
                            f"{_command('--list-infected', folder)}")
        if expand:
            for path, file_entry in sorted(entry["files"].items()):
                _print_file(path, file_entry, _L2, _L3)


def _print_files(title: str, entries: dict, note: str, top: int | None = None) -> None:
    print(f"\n[bold]=== {title} ({len(entries)}) ===[/bold]")
    print(note)
    for key, entry in sorted(entries.items())[:top]:
        _print_file(key if isinstance(key, str) else key[0], entry, _L1, _L2)
    if top is not None and len(entries) > top:
        print(f"\n{_L1}… and {len(entries) - top} more: {shown(_read())} list allowed")


def allowed_report(engine: Engine, paths: list[str] | None = None, top: int = 10) -> int:
    """The end-of-run section: the --list-allowed layout, limited to the
    run's scope (`paths`, as for the other reports). Every folder that
    overlaps the scope is shown; files stop at `top`. Returns how many
    folders and files there are in scope."""
    folders, files, _gone = _gather(engine)
    if paths:
        scope = [str(p).rstrip("/") or "/" for p in paths]
        folders = {f: e for f, e in folders.items()
                   if any(_under(f, p) or _under(p, f) for p in scope)}
        files = {f: e for f, e in files.items() if any(_under(f, p) for p in scope)}
    if folders:
        _print_folders(folders, expand=False)
    if files:
        _print_files("FILES YOU ALLOWED", files,
                     "Flagged by ClamAV, and marked by you as false positives; not counted as "
                     f"infected. Undo one with {shown(_cmd())} unallow PATH.", top=top)
    return len(folders) + len(files)


def list_allowed(engine: Engine, expand: bool = False) -> int:
    """Everything you've allowed: each folder once, with its signatures, then
    each file once, with its signatures. A file that a folder covers (same
    signature, inside it) is counted under the folder; with `expand`
    (--list-allowed-all) it's also listed there, one level in. Returns how
    many folders and files were listed."""
    stale = len(orphaned(engine))
    if stale:
        print_unwrapped(f"[yellow]! {stale} file{'s' if stale != 1 else ''} recorded as allowed "
                        f"{'have' if stale != 1 else 'has'} no allowance any more, so "
                        f"{'they count' if stale != 1 else 'it counts'} as infected (see "
                        f"{shown(_read())} list infected).[/yellow]")
    folders, files, gone = _gather(engine)
    if not folders and not files and not gone:
        print(f"Nothing is allowed. ({shown(_cmd())} allow PATH marks a flagged file as a false positive.)")
        return 0
    if folders:
        _print_folders(folders, expand)
        if not expand:
            print(f"\n{_L1}{shown(_read())} list allowed --all also lists the files in each folder.")
    if files:
        _print_files("FILES YOU ALLOWED", files, f"Undo one with {shown(_cmd())} unallow PATH.")
    if gone:
        _print_files("ALLOWED, BUT NOT ON DISK NOW", gone,
                     "No tracked file has this content right now; shown where it was when you "
                     "allowed it. If it comes back unchanged, it's still allowed.")
    return len(folders) + len(files) + len(gone)

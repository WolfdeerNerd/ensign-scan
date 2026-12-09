"""Findings: what each engine found in each file, and when.

files.scan_status stays the summary every report reads. A finding is the
history behind it: which engine found which signature in which content,
when it was first and last seen, and whether it is open, allowed or gone.
It's what lets two engines flag one file without one hiding the other,
and what evidence (evidence.py) is attached to.

The rules, kept by the scanner in the same transaction as the verdict:

* A ClamAV pass on a file speaks for the ClamAV engines (CLAMAV_ENGINES:
  clamd or clamscan, the sweep, and the sweep's YARA pass, which all use
  ClamAV's signatures). Each signature it reports (clamscan --allmatch and
  the sweep report every one) is a finding of its own: open, or allowed
  if you allowed that one. Any other open ClamAV hit on that file is gone,
  since ClamAV no longer reports it. A clean result makes them all gone.
* A file whose content changed since its hits were found has them all
  gone, whatever the new scan says (an error included): they were about
  other content.
* A sweep of a file too large for ClamAV that finished and found nothing
  makes its ClamAV-engine hits gone (clamav_found_nothing). One that
  couldn't recheck the part that found a hit changes nothing (see
  scanner._earlier_hit_stands).
* An error on unchanged content changes nothing: no engine has given a
  new answer, and the file keeps its verdict (scanner._upsert_file).

tidy() runs at the start of each run: it removes findings and evidence of
files that are no longer recorded, and brings each finding's state in line
with your allowances (which can change without a scan, and in protected
mode are root's).
"""
from __future__ import annotations

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from .models import CLAMAV_ENGINES, Evidence, FileRecord, Finding, ScanStatus, utcnow

OPEN, ALLOWED, GONE = "open", "allowed", "gone"


def has_signatures(outcome) -> bool:
    """Whether a scan outcome names signatures that matched: infected,
    allowed, or not fully scanned with every match allowed (a limits alert
    alone names no signature)."""
    from .clamd import is_note
    if outcome is None:
        return False
    if outcome.status in (ScanStatus.INFECTED, ScanStatus.ALLOWED):
        return True
    return (outcome.status == ScanStatus.INCOMPLETE and outcome.threat_name is not None
            and not is_note(outcome.threat_name))


def record_outcome(session: Session, record: FileRecord, outcome, allowed=frozenset()) -> None:
    """Bring `record`'s findings in line with a new scan `outcome` (a
    clamd.ScanOutcome): one finding per signature it names. `allowed`: the
    (SHA-256, signature, engine) keys you allowed (allowlist.key). The
    caller has flushed the record and commits."""
    from .allowlist import key   # allowlist imports models only; no cycle
    status = outcome.status
    if has_signatures(outcome):
        now = utcnow()
        kept: list[int] = []
        for signature, engine in outcome.signatures or [("Unknown", outcome.engine)]:
            state = (ALLOWED if status == ScanStatus.ALLOWED
                     or key(record.file_hash, signature, engine) in allowed else OPEN)
            found = session.query(Finding).filter(
                Finding.file_id == record.id, Finding.engine == engine,
                Finding.signature == signature, Finding.content_hash == record.file_hash).first()
            if found is None:
                found = Finding(file_id=record.id, engine=engine, signature=signature,
                                content_hash=record.file_hash, detail=outcome.raw,
                                first_seen=now, last_seen=now, state=state)
                session.add(found)
                session.flush()
            else:
                found.last_seen, found.state, found.detail = now, state, outcome.raw
            kept.append(found.id)
        if outcome.engine in CLAMAV_ENGINES:
            _gone(session, record.id, CLAMAV_ENGINES, keep=kept)
    elif status == ScanStatus.CLEAN and outcome.engine in CLAMAV_ENGINES:
        _gone(session, record.id, CLAMAV_ENGINES)


def file_ids(engine: Engine) -> set[int]:
    """The files that have findings which aren't gone."""
    with Session(engine) as session:
        return {row[0] for row in session.query(Finding.file_id).filter(Finding.state != GONE).distinct()}


def content_changed(session: Session, file_id: int) -> None:
    """The file's content changed without a scan: its findings were about
    other content."""
    _gone(session, file_id, None)


def clamav_found_nothing(session: Session, file_id: int) -> None:
    """The sweep found none of ClamAV's signatures in a file it can't scan
    whole: an earlier hit there (older signatures, say) is no longer found."""
    _gone(session, file_id, CLAMAV_ENGINES)


def _gone(session: Session, file_id: int, engines, keep: list[int] | None = None) -> None:
    query = session.query(Finding).filter(Finding.file_id == file_id, Finding.state != GONE)
    if engines is not None:
        query = query.filter(Finding.engine.in_(engines))
    if keep:
        query = query.filter(Finding.id.notin_(keep))
    query.update({Finding.state: GONE}, synchronize_session=False)


def forget(session: Session, file_ids: list[int]) -> None:
    """Delete the findings and evidence of records about to be deleted.
    The caller commits."""
    for start in range(0, len(file_ids), 500):   # see allowlist.reconcile
        chunk = file_ids[start:start + 500]
        for table in (Finding, Evidence):
            session.query(table).filter(table.file_id.in_(chunk)).delete(synchronize_session=False)


def tidy(engine: Engine) -> None:
    """At the start of a run: drop findings and evidence of files no longer
    recorded, and match each finding's state to your allowances."""
    from .allowlist import allowed_keys, key   # allowlist imports models only; no cycle
    keys = allowed_keys(engine)
    with Session(engine) as session:
        for table in (Finding, Evidence):
            session.query(table).filter(
                ~table.file_id.in_(session.query(FileRecord.id))).delete(synchronize_session=False)
        for found in session.query(Finding).filter(Finding.state != GONE):
            state = ALLOWED if key(found.content_hash, found.signature, found.engine) in keys else OPEN
            if found.state != state:
                found.state = state
        session.commit()


def current(session: Session, file_ids) -> dict[int, list[Finding]]:
    """The open and allowed findings of these files, newest first."""
    result: dict[int, list[Finding]] = {}
    ids = list(file_ids)
    for start in range(0, len(ids), 500):   # see allowlist.reconcile: SQLite's variable limit
        for found in session.query(Finding).filter(
                Finding.file_id.in_(ids[start:start + 500]), Finding.state != GONE).order_by(
                Finding.last_seen.desc()):
            result.setdefault(found.file_id, []).append(found)
    return result


def signatures(session: Session, records) -> dict[int, list[tuple[str, str]]]:
    """Every (signature, engine) each record's current content is flagged
    by, first seen first: its findings that aren't gone, else (a record
    from before findings were kept) the one signature the record names.
    `records`: FileRecords, or rows with id, file_hash, threat_name and
    threat_engine."""
    from .models import ENGINE_CLAMAV
    by_id = {r.id: r for r in records}
    result: dict[int, list[tuple[str, str]]] = {}
    ids = list(by_id)
    for start in range(0, len(ids), 500):   # see allowlist.reconcile: SQLite's variable limit
        for found in session.query(Finding).filter(
                Finding.file_id.in_(ids[start:start + 500]), Finding.state != GONE).order_by(
                Finding.first_seen, Finding.id):
            if found.content_hash == by_id[found.file_id].file_hash:
                pair = (found.signature, found.engine)
                if pair not in result.setdefault(found.file_id, []):
                    result[found.file_id].append(pair)
    for file_id, r in by_id.items():
        named = (r.threat_name or "Unknown", r.threat_engine or ENGINE_CLAMAV)
        found = result.get(file_id) or [named]
        if named in found:   # the one the record names first, as the lists show it
            found = [named] + [pair for pair in found if pair != named]
        result[file_id] = found
    return result

"""SQLAlchemy models for Ensign.

Models hold data only. Change-detection logic, scanning, and reporting
live elsewhere.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
    and_,
    or_,
    type_coerce,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Which detector found something. A hit, and an allowance for one, belongs
# to one engine: allowing a false positive from one never silences another.
ENGINE_CLAMAV = "clamav"            # clamd or clamscan, whole files or the sweep's slices
ENGINE_CLAMAV_YARA = "clamav-yara"  # the sweep's YARA pass: Ensign's translations of ClamAV signatures
CLAMAV_ENGINES = (ENGINE_CLAMAV, ENGINE_CLAMAV_YARA)   # what a ClamAV pass on a file speaks for


class ScanStatus(str, Enum):
    CLEAN = "clean"
    INFECTED = "infected"
    ERROR = "error"
    PENDING = "pending"
    # Recorded without being opened: no hash (file_hash is ""), no clamd
    # verdict. Before 0.8.6, every file whose path matched a high-confidence
    # credential pattern; those are scanned now, and db.py sends rows left
    # from then to be scanned once. Distinct from ERROR so it drops out of
    # error_summary() and suggest_fixes() without either special-casing it.
    CLASSIFIED = "classified"
    # ClamAV did not scan all of this file: it is past a scan limit ClamAV
    # can't lift -- most often larger than ~2 GiB, which no ClamAV tool can
    # scan. Hashed and tracked for changes like any file, but its contents
    # were not checked, so it must never count as clean. threat_name holds
    # ClamAV's reason (Heuristics.Limits.Exceeded.MaxFileSize, ...).
    INCOMPLETE = "incomplete"
    # ClamAV flagged this file, and you told Ensign it's a false positive
    # (ensign-scan --allow). Only for this exact content (SHA-256) and this
    # exact signature and engine: if the file changes, or another signature
    # or engine hits it, it is flagged again. Listed in its own section every run, never
    # hidden; doesn't count as infected for alerts or the exit code.
    # threat_name keeps the signature. See allowlist.py.
    ALLOWED = "allowed"


# scan_result for a file Ensign itself couldn't open or read, so ClamAV never
# saw it. Kept apart from clamd's own error text: reports.suggest_fixes()
# explains the two differently, and error_summary() groups by this text.
OPEN_FAILED = "Ensign could not open this file"


def open_failed_result(exc: OSError) -> str:
    """e.g. "Ensign could not open this file (Permission denied)". No ": "
    in it, so error_summary() keeps the whole sentence as the cause."""
    return f"{OPEN_FAILED} ({exc.strerror or type(exc).__name__})"


def is_open_failed(raw: str | None) -> bool:
    return (raw or "").startswith(OPEN_FAILED)


class FsPath(TypeDecorator):
    """A filesystem path or name, stored so that ANY name round-trips exactly.

    Linux filenames are bytes; most are valid UTF-8, but not all (old
    archives, Wine/Proton folders and files from Windows can hold names in
    other encodings). Python represents the undecodable bytes as
    "surrogate" characters, which SQLite's text type can't store, so such
    files used to be silently dropped from the database.

    Valid UTF-8 names -- practically all of them -- are stored as TEXT,
    exactly as before, so existing databases need no migration. Any other
    name is stored as its original bytes (a BLOB) in the same column, and
    turned back into the same Python string when read. Each name has one
    stored form, so the UNIQUE constraint and == lookups work unchanged.

    The one thing that differs is sorting: SQLite orders every BLOB after
    every TEXT value, so range queries need a second, byte-wise branch --
    see path_under().
    """
    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        value = str(value)
        try:
            value.encode("utf-8")
            return value
        except UnicodeEncodeError:
            return value.encode("utf-8", "surrogateescape")

    def process_result_value(self, value, dialect):
        if isinstance(value, bytes):
            return value.decode("utf-8", "surrogateescape")
        return value


class SafeText(TypeDecorator):
    """Free text that may quote a filename: clamd's and clamscan's replies
    repeat the path they scanned. Unlike a path it's only ever displayed,
    so a name that isn't valid UTF-8 is stored with its bytes written as
    \\xNN (lossless enough to read, and valid text for SQLite)."""
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        try:
            value.encode("utf-8")
            return value
        except UnicodeEncodeError:
            return value.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def path_under(column, directory: str):
    """SQL condition: `column` is a path inside `directory` (at any depth).

    Not LIKE: in LIKE, "_" and "%" are wildcards and SQLite matches ASCII
    case-insensitively, so "~/my_docs/%" also matched "~/myXdocs" and
    "~/My_Docs". Instead this is a range on the text itself. Every path
    inside "/a/b" starts with "/a/b/", and sorts at or after "/a/b/" but
    before "/a/b0" -- "0" is the character right after "/". Exact, case-
    sensitive, and able to use the column's index.
    """
    base = directory.rstrip("/") + "/"
    end = base[:-1] + "0"
    text_range = and_(column >= base, column < end)
    # Names stored as bytes (see FsPath) sort after all text in SQLite, so
    # the text range never reaches them. The same range, compared as bytes,
    # finds them; for text rows it's always false, so nothing is counted
    # twice. UTF-8 sorts in the same order as the characters it encodes,
    # so both branches agree on what "inside" means.
    as_bytes = type_coerce(column, LargeBinary)
    byte_range = and_(as_bytes >= base.encode("utf-8", "surrogateescape"),
                      as_bytes < end.encode("utf-8", "surrogateescape"))
    return or_(text_range, byte_range)


class FileRecord(Base):
    __tablename__ = "files"

    id = Column(Integer, primary_key=True)
    filepath = Column(FsPath, unique=True, nullable=False)
    filename = Column(FsPath, nullable=False)
    file_hash = Column(String, nullable=False, index=True)
    file_size = Column(Integer)

    # Exact nanosecond mtime from stat(). Stored as an integer so
    # change detection is a plain == with no float/timezone loss.
    mtime_ns = Column(Integer)

    # When Ensign first saw the current content (ns since the epoch): the
    # file's modification time then, never later than then. The same
    # content keeps it, so renewing the time (touch) doesn't renew a long
    # rest (history.dormant).
    content_since_ns = Column(Integer)

    # Exact nanosecond ctime (inode change time). Unlike mtime, a process
    # can't set ctime backwards with utimensat(); any content write, chmod,
    # chown or rename bumps it. Checked alongside (size, mtime_ns) so a
    # file edited and then given back its old mtime still gets rescanned.
    # NULL on rows from before this column existed; those get rescanned once.
    ctime_ns = Column(Integer)

    # Version of the ClamAV signature database the last real verdict was
    # produced under (clamd's VERSION). Lets Ensign rescan files that were
    # clean under an older database. NULL = unknown (older rows, or clamd
    # didn't report a version).
    sig_version = Column(Integer)

    scan_status = Column(String, default=ScanStatus.PENDING.value, index=True)
    scan_result = Column(SafeText)
    threat_name = Column(SafeText)
    # The engine behind threat_name (ENGINE_*). NULL for ClamAV, which is
    # what every hit recorded before 0.10.0 was (db.py upgrades the sweep's
    # YARA hits).
    threat_engine = Column(String)
    # Set when the file is named like a credential format with a fixed start
    # (a .kdbx, a .ppk, an SSH key...) but doesn't start that way: why
    # (secrets.format_mismatch). NULL when it matches, or has no such name.
    format_mismatch = Column(SafeText)
    # What the file is by its first bytes (filekind.py): "program", "script",
    # "zip", or "" for none of these. NULL: not known (scanned before this
    # column existed, or its first bytes couldn't be read), never "none".
    file_kind = Column(String)
    # Why the last check of a flagged file failed. Its verdict was kept: an
    # error never counts as "nothing found" (scanner._upsert_file). Cleared
    # by the next check that gives an answer.
    last_error = Column(SafeText)
    last_scanned = Column(DateTime)

    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    def __repr__(self) -> str:
        return f"<FileRecord {self.filepath!r} {self.scan_status}>"


class Allowance(Base):
    """One "allowed by you": this exact content flagged by this exact
    signature is a false positive, in your judgment. Keyed on content, not
    path -- an identical copy elsewhere is the same false positive, and a
    changed file is not covered."""
    __tablename__ = "allowances"
    __table_args__ = (UniqueConstraint("file_hash", "threat_name", "engine"),)

    id = Column(Integer, primary_key=True)
    file_hash = Column(String, nullable=False, index=True)   # SHA-256
    threat_name = Column(SafeText, nullable=False)
    # The engine that flagged it (ENGINE_*): an allowance covers that engine
    # only. Every allowance made before 0.10.0 was for ClamAV.
    engine = Column(String, nullable=False, default=ENGINE_CLAMAV, server_default=ENGINE_CLAMAV)
    # Where the file was when you allowed it: for the listing only.
    filepath = Column(FsPath, nullable=False)
    allowed_at = Column(DateTime, default=utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<Allowance {self.file_hash[:12]} {self.threat_name!r}>"


class AllowedFolder(Base):
    """A folder you ran --allow-folder on, for one signature. It allows
    nothing by itself: every allowed file has its own Allowance, tied to
    its content. This row only remembers that you did it, so a later run
    can tell you when a new or changed file there is flagged by the same
    signature, and --list-allowed can show the folder."""
    __tablename__ = "allowed_folders"
    __table_args__ = (UniqueConstraint("folder", "threat_name", "engine"),)

    id = Column(Integer, primary_key=True)
    folder = Column(FsPath, nullable=False)
    threat_name = Column(SafeText, nullable=False)
    engine = Column(String, nullable=False, default=ENGINE_CLAMAV, server_default=ENGINE_CLAMAV)
    allowed_at = Column(DateTime, default=utcnow, nullable=False)       # the first time
    last_allowed_at = Column(DateTime, default=utcnow, nullable=False)  # the latest time

    def __repr__(self) -> str:
        return f"<AllowedFolder {self.folder!r} {self.threat_name!r}>"


class Finding(Base):
    """One thing one engine found in one file's content: the history behind
    files.scan_status, which stays the summary every report reads.

    A ClamAV pass on a file speaks for the ClamAV engines (CLAMAV_ENGINES):
    the hit it reports is open (or allowed); any other open hit of theirs on
    that file is gone, since ClamAV no longer reports it. A clean result, or
    the file's content changing, makes them all gone. Rows of files that are
    no longer recorded are removed at the start of each run."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("file_id", "engine", "signature", "content_hash"),)

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, nullable=False, index=True)    # files.id
    engine = Column(String, nullable=False)
    signature = Column(SafeText, nullable=False)
    detail = Column(SafeText)                                # the engine's own words
    content_hash = Column(String, nullable=False)            # SHA-256 of what it was found in
    first_seen = Column(DateTime, default=utcnow, nullable=False)
    last_seen = Column(DateTime, default=utcnow, nullable=False)
    state = Column(String, nullable=False, default="open")   # open, allowed or gone

    def __repr__(self) -> str:
        return f"<Finding {self.engine}:{self.signature!r} {self.state}>"


class PackageCheck(Base):
    """A file whose content a scan saw change, waiting to be checked against
    the package manager (pkgcheck). Written with the file's record; taken
    off only on a definite answer, so a check that fails is tried again.
    State: your own database."""
    __tablename__ = "package_checks"

    id = Column(Integer, primary_key=True)
    path = Column(FsPath, unique=True, nullable=False)
    content_hash = Column(String, nullable=False)   # the content seen, SHA-256 hex
    new = Column(Boolean, default=False, nullable=False)   # a new file, not a changed one
    added_at = Column(DateTime, default=utcnow, nullable=False)


class History(Base):
    """What happened to a file, when (status history). Only what matters is
    recorded: a file becoming flagged or unflagged, any change to a file that
    was ever flagged, flagged content moved or copied to another path, and a
    flagged file's record purged. Ordinary churn (new clean files, clean
    files changing) writes nothing. See history.py.

    Keyed by path and content, never by files.id: SQLite can give a deleted
    record's id to the next new file. Rows are never updated or deleted by
    Ensign, except acknowledged_at and resolution (for listed events)."""
    __tablename__ = "history"
    __table_args__ = (Index("ix_history_path_at", "path", "at"),)

    id = Column(Integer, primary_key=True)
    at = Column(DateTime, default=utcnow, nullable=False, index=True)
    event = Column(String, nullable=False)        # one of the event names in history.py
    path = Column(FsPath, nullable=False)         # the path then
    other_path = Column(FsPath)                   # moved or copied: where the content was before
    status_before = Column(String)                # None: no record before
    status_after = Column(String)                 # None: the record went (gone)
    content_hash = Column(String, nullable=False, default="", index=True)   # "": not kept (credential file)
    previous_hash = Column(String)
    engine = Column(String)
    signature = Column(SafeText)
    detail = Column(SafeText)
    acknowledged_at = Column(DateTime)
    resolution = Column(SafeText)   # dormant-changed: how it was explained, or why it wasn't

    def __repr__(self) -> str:
        return f"<History {self.event} {self.status_before}->{self.status_after}>"


class Evidence(Base):
    """A fact about a flagged file from a source other than the engine that
    flagged it, for the reports. It never changes a verdict: a file is clean
    only when a scan says so, and allowed only when you allow it.

    One row per (file, source), replaced each time it's checked, tied to the
    content it was checked against: a fact about other content isn't shown.
    Sources: "package" (pacman, dpkg or rpm owns the file; see pkgdb.origins),
    "steam" (Steam's record of a game's files; see steam.py) and "sandbox"
    (the sandbox stopped ClamAV while it scanned this content; see
    evidence.record_sandbox_stop)."""
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("file_id", "source"),)

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, nullable=False, index=True)    # files.id
    source = Column(String, nullable=False)
    verdict = Column(String, nullable=False)                 # the source's answer, e.g. pkgdb's "package"
    subject = Column(SafeText)                               # e.g. the package's name
    content_hash = Column(String, nullable=False)
    checked_at = Column(DateTime, default=utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<Evidence {self.source}:{self.verdict} {self.subject!r}>"


class DirectoryRecord(Base):
    """No longer used. It tracked folders under snapshot_roots, retired in
    0.12.1 (every file is now checked each run). The table is kept so older
    databases open unchanged, and migrate.py recognises a database by it."""

    __tablename__ = "directories"

    id = Column(Integer, primary_key=True)
    directory_path = Column(FsPath, unique=True, nullable=False)
    directory_name = Column(FsPath, nullable=False)
    mtime_ns = Column(Integer)
    # NULL for folders recorded before 0.8.6: treated as changed once.
    ctime_ns = Column(Integer)
    last_scanned = Column(DateTime)

    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    def __repr__(self) -> str:
        return f"<DirectoryRecord {self.directory_path!r}>"


class PersistenceEntry(Base):
    """One startup entry you acknowledged with --acknowledge or
    --acknowledge-all: a file in a place programs use to start themselves
    again after a reboot or login (a systemd unit, ~/.bashrc, a cron job,
    ...), as it was when you acknowledged it. The persistence audit reports
    an entry that has no row here, differs from its row, or has a row but
    is gone. See persistence.py."""
    __tablename__ = "persistence_entries"

    id = Column(Integer, primary_key=True)
    path = Column(FsPath, unique=True, nullable=False)
    category = Column(String, nullable=False)
    # "file", "symlink", or the type of anything else found there ("fifo",
    # "socket", "device", "directory").
    kind = Column(String, nullable=False)
    # A file's SHA-256, a symlink's target (a path, so FsPath), or "" for
    # the other kinds. For a credential-looking file, which is never
    # opened, its size, modification time and change time instead (see
    # persistence.py).
    digest = Column(FsPath, nullable=False, default="")
    mode = Column(Integer)   # permission bits (st_mode & 0o7777)
    uid = Column(Integer)
    gid = Column(Integer)
    acknowledged_at = Column(DateTime, default=utcnow, nullable=False)

    def __repr__(self) -> str:
        return f"<PersistenceEntry {self.path!r} {self.kind}>"


class SteamSnapshot(Base):
    """What one installed Steam depot (a part of a game) looked like the
    last time Ensign saw it, so the next update can be compared with it
    (steamwatch.py). State, not a decision: kept in your own database.

    `files` is one 8-byte token per file of the build (from its name and
    content hashes), sorted, so "how many files did this update add or
    change" needs no names. `code` keeps the names and SHA-1s of the
    programs and scripts only, as JSON, so what an update added or changed
    among those can be named. Encrypted manifests have no names: code is
    then empty, and only the size of an update is compared."""
    __tablename__ = "steam_snapshots"
    __table_args__ = (UniqueConstraint("appid", "depot"),)

    id = Column(Integer, primary_key=True)
    appid = Column(String, nullable=False, index=True)
    depot = Column(String, nullable=False)
    manifest = Column(String, nullable=False)
    game = Column(SafeText)                    # the game's name then, to notice a rename
    library = Column(SafeText)                 # the Steam library it was in
    files = Column(LargeBinary, nullable=False)
    code = Column(Text, nullable=False, default="{}")
    seen_at = Column(DateTime, default=utcnow, nullable=False)


class SteamPending(Base):
    """Something the Steam watch found that needs a look: a Workshop item
    carrying code, an update worth a look, or a renamed game. Listed until
    its key is acknowledged (SteamAcknowledged). State: your own database."""
    __tablename__ = "steam_pending"

    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True, nullable=False)
    kind = Column(String, nullable=False)      # "workshop", "update" or "rename"
    appid = Column(String, nullable=False)
    game = Column(SafeText)
    library = Column(SafeText)                 # the Steam library it was found in
    detail = Column(SafeText, nullable=False)  # what it found, one reason per line
    found_at = Column(DateTime, default=utcnow, nullable=False)


class SteamAcknowledged(Base):
    """A Steam watch finding you've looked at (acknowledge-steam). A
    decision, like an allowance: in protected mode it lives in root's copy
    (protect.DECISION_TABLES), and only sudo can add one. The key says
    exactly what was acknowledged -- a build's manifest, a Workshop item's
    current code files, a game's new name -- so anything that changes after
    gets a new key and is listed again."""
    __tablename__ = "steam_acknowledged"

    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True, nullable=False)
    acknowledged_at = Column(DateTime, default=utcnow, nullable=False)

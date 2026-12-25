"""The Steam watch: Workshop items that carry code, and game updates worth a look.

Steam's own record says where a file came from, not whether it's safe
(steam.py): games have shipped malware inside their official Steam builds,
often as a clean game first and a malicious update later (BlockBlasters),
or an old game renamed and then updated (Beyond The Dark). And Workshop
items are uploaded by anyone (Wallpaper Engine, Project Zomboid, People
Playground). So, on every scan, this reads Steam's files and lists:

  workshop  a Workshop item (steamapps/workshop/content/<appid>/<item>) with
            programs, scripts or password-protected zips in it (a scanner
            can't look inside those): static content (wallpapers, maps,
            music) shouldn't need any. Lua on its own doesn't count (some
            games run Lua mods by design). A program or script is told by its
            name, or by its first bytes, which the scan records as it reads
            each file (filekind.py): renamed to look like data, or with no
            extension, it's still one. What's in an item comes from the
            scan's own records, so every file the scan saw counts; items the
            scans don't reach, or whose files' first bytes aren't recorded
            yet, are counted in a note under the list.
  update    a game's depot changed build since Ensign last saw it, and
              - a small update (5 files or fewer) adds a program or script,
              - a small update changes a program, or
              - the update adds scripts (.bat, .ps1, .vbs, .js, .py, ...);
            or Steam's record of the new build has its names encrypted, so
            none of that can be told (listed rather than guessed at).
            Measured on a real machine before choosing these: across 80
            legitimate updates they fired 0, 2 and 3 times; "an update changes
            a program" (25 times) is left out as noise.
  rename    a game's name changed since Ensign last saw it.

Each finding has an ID that says exactly what it's about (the build's
manifest, the item's current code files, the new name), and is listed until
you acknowledge it (acknowledge-steam ID, or --all). Anything that changes
after that gets a new ID and is listed again.

What it never does: change, delete or move anything of Steam's, unsubscribe
from or disable an item, start or stop a game, or talk to Steam's servers.
It reads Steam's text files and manifests, lists folders, and reads your
scans' records. The only files it opens are zip archives in Workshop
items (by name or by their first bytes), to read the flag that says
they're password-protected.

What it can't do: the first time it sees a game, it just records it (there's
nothing to compare with yet); a build whose record is missing or unreadable
can't be compared (it's listed as not checked, every run until it can be,
never taken as "nothing worth a look"), and so is Steam's list of
libraries, or a library or Workshop folder, when it can't be read or listed
(their games go unchecked, and what was found there is kept); a game
malicious from its first build gives no "update" (the scan and the Steam
line under a hit still apply); and malware
running as you could edit Ensign's records along with Steam's, as with the
rest of Ensign's state (see the README's "Malware running as you").
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
import re
import textwrap
import zipfile
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from . import filekind, history, steam, trust
from .fsutil import NotScannable, is_dir_or_raise, is_gone, open_for_scan, printable
from .models import FileRecord, SteamAcknowledged, SteamPending, SteamSnapshot, path_under, utcnow

log = logging.getLogger(__name__)

PROGRAMS = frozenset({".exe", ".dll", ".scr", ".com", ".sys", ".msi", ".so", ".jar"})
SCRIPTS = frozenset({".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".sh"})
CODE = PROGRAMS | SCRIPTS
SMALL = 5                       # files added or changed, at most, for a "small" update
_MAX_NAMES = 5                  # file names shown per reason


# What an ID looks like: kind, app id, then the parts that pin down what was
# looked at. Only these characters, so a pasted command needs no quoting.
_KEY = re.compile(r"(workshop-[0-9]+-[0-9]+-[0-9a-f]{12}|update-[0-9]+-[0-9]+-[0-9]+|rename-[0-9]+-[0-9a-f]{12})")
_PROTECTED = False   # set for protected runs: acknowledging then needs sudo --protected


def valid_key(key: str) -> bool:
    return isinstance(key, str) and _KEY.fullmatch(key) is not None


def _number(text) -> bool:
    """An ID made of ASCII digits only ("١٢٣".isdigit() is True too)."""
    return isinstance(text, str) and text.isascii() and text.isdigit()


def show_protected_commands() -> None:
    global _PROTECTED
    _PROTECTED = True


@dataclass
class Finding:
    key: str
    kind: str                   # "workshop", "update" or "rename"
    appid: str
    game: str
    detail: list[str]
    library: str | None = None


@dataclass
class Coverage:
    """What the watch couldn't check, for the note under the list."""
    workshop: dict[str, int] = field(default_factory=dict)   # library: Workshop items without scan records
    kinds: dict[str, int] = field(default_factory=dict)      # library: items with files of unknown kind
    unread: list[str] = field(default_factory=list)          # depots whose build couldn't be compared
    lists: list[str] = field(default_factory=list)           # library lists, or libraries, that can't be read

    def __bool__(self) -> bool:
        return bool(self.workshop or self.kinds or self.unread or self.lists)


# ----------------------------------------------------------------------
# Where Steam is
# ----------------------------------------------------------------------

libraries = steam.libraries   # every Steam library: the Steam folders in your home, plus those they list


def _apps(library: Path, unreadable: list[str] | None = None,
          unlisted: list[str] | None = None) -> dict[str, tuple[str | None, dict[str, str]]]:
    """{appid: (name or None, {depot: manifest id})} for the games installed
    there. unreadable: gets the app IDs (from the file names) of the
    appmanifests that can't be read or are cut short, which say nothing
    about what's installed -- not that the game is gone. unlisted: gets the
    steamapps folder, "path (reason)", when it's there but can't be listed
    (glob() would answer "no games" for that)."""
    apps: dict[str, tuple[str | None, dict[str, str]]] = {}
    steamapps = library / "steamapps"
    try:
        names = os.listdir(steamapps)
    except OSError as exc:
        _note_unlisted(unlisted, steamapps, exc)
        return apps
    acfs = sorted(steamapps / n for n in names if fnmatch.fnmatchcase(n, "appmanifest_*.acf"))
    for acf in acfs:
        text = steam._read_text(acf)
        try:
            state = steam.parse_vdf(text, strict=True).get("appstate") if text else None
        except ValueError:
            state = None
        if not isinstance(state, dict) or not _number(state.get("appid")):
            appid = acf.name.removeprefix("appmanifest_").removesuffix(".acf")
            if unreadable is not None and _number(appid):
                unreadable.append(appid)
            continue
        depots = state.get("installeddepots", {})
        depots = {d: v["manifest"] for d, v in depots.items()
                  if _number(d) and isinstance(v, dict) and _number(v.get("manifest"))} \
            if isinstance(depots, dict) else {}
        name = steam.game_label(state["name"]) if isinstance(state.get("name"), str) and state["name"].strip() \
            else None
        apps[state["appid"]] = (name, depots)
    return apps


def _suffix(name: str) -> str:
    return os.path.splitext(name)[1].lower()


# ----------------------------------------------------------------------
# A build, as a snapshot
# ----------------------------------------------------------------------

def _snapshot(data: bytes) -> tuple[bytes, dict[str, str], bool]:
    """(sorted 8-byte tokens for every file, {lowercased name: content SHA-1
    hex} for programs and scripts, names encrypted)."""
    encrypted, entries = steam.read_entries(data)
    tokens = sorted({hashlib.sha1(e.name_hash + e.content_hash).digest()[:8] for e in entries})
    code: dict[str, str] = {}
    if not encrypted:
        for e in entries:
            name = e.name.decode("utf-8", "replace").replace("\\", "/").lower()
            if _suffix(name) in CODE:
                code[name] = e.content_hash.hex()
    return b"".join(tokens), code, encrypted


def _tokens(blob: bytes) -> set[bytes]:
    return {blob[i:i + 8] for i in range(0, len(blob), 8)}


def _listed(label: str, names: list[str]) -> list[str]:
    """A label, then its names one per line under it, the last one ending
    the list (or "and N more.")."""
    shown_names = names[:_MAX_NAMES]
    rest = len(names) - len(shown_names)
    lines = [label]
    for i, name in enumerate(shown_names):
        last = i == len(shown_names) - 1
        # printable(): a name is chosen by whoever made the file (a game's
        # developer, a Workshop author), and a newline in it would start a
        # line of its own here -- a fake "ID:" line, say.
        lines.append(f"    {printable(name)}{'.' if last and not rest else ','}")
    if rest:
        lines.append(f"    and {rest} more.")
    return lines


def compare(old_files: bytes, old_code: dict[str, str], new_files: bytes, new_code: dict[str, str],
            encrypted: bool) -> list[list[str]]:
    """The reasons an update is worth a look, each as its lines; [] if none."""
    touched = len(_tokens(new_files) - _tokens(old_files))   # files added or changed
    if encrypted:
        return []   # no names to tell code from data
    added = sorted(n for n in new_code if n not in old_code)
    changed_programs = sorted(n for n in new_code if n in old_code and new_code[n] != old_code[n]
                              and _suffix(n) in PROGRAMS)
    added_scripts = [n for n in added if _suffix(n) in SCRIPTS]
    reasons = []
    small = f"A small update ({touched} file{'s' if touched != 1 else ''} added or changed)"
    if touched <= SMALL and added:
        reasons.append(_listed(f"{small} adds code:", added))
    if touched <= SMALL and changed_programs:
        reasons.append(_listed(f"{small} changes a program:", changed_programs))
    if added_scripts and not (touched <= SMALL and added):
        reasons.append(_listed("The update adds scripts:", added_scripts))
    return reasons


# ----------------------------------------------------------------------
# Workshop
# ----------------------------------------------------------------------

def _workshop_updated(library: Path, appid: str) -> dict[str, str]:
    """{item id: the day Steam last updated it} from appworkshop_<appid>.acf.
    Steam keeps no item names on disk (those are on its servers)."""
    text = steam._read_text(library / "steamapps" / "workshop" / f"appworkshop_{appid}.acf")
    state = steam.parse_vdf(text).get("appworkshop", {}) if text else {}
    items = state.get("workshopitemsinstalled", {}) if isinstance(state, dict) else {}
    days = {}
    for item, info in items.items() if isinstance(items, dict) else ():
        stamp = info.get("timeupdated") if isinstance(info, dict) else None
        if _number(item) and _number(stamp):
            try:
                days[item] = datetime.fromtimestamp(int(stamp), timezone.utc).strftime("%Y-%m-%d")
            except (OverflowError, OSError, ValueError):
                pass
    return days


def _locked_zip(path: Path) -> bool | None:
    """A zip archive whose files need a password to open: its header flags
    say so. Only that flag is read; nothing in the archive is opened. A
    scanner can't look inside, which is why such an archive has carried
    malware in Workshop items (the password in its file name).

    None: it couldn't be read, so whether it's locked is unknown (listed,
    not taken as "not locked"). False also for a symlink or anything that
    isn't a regular file; opened the way the scanner opens files, so a
    FIFO swapped in can't hang the run."""
    if path.is_symlink():
        return False
    try:
        fd, _st = open_for_scan(path)
    except (NotScannable, FileNotFoundError):   # not a file, or gone (a record can outlive it)
        return False
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb", closefd=False) as f, zipfile.ZipFile(f) as zf:
            return any(info.flag_bits & 1 for info in zf.infolist())
    except (OSError, EOFError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, RuntimeError,
            NotImplementedError):
        return None
    finally:
        os.close(fd)


def _note_unlisted(unlisted: list[str] | None, folder: Path, exc: OSError) -> None:
    """A folder that's there but can't be listed is named; one that isn't
    there is nothing to check (no Workshop items, or a drive not mounted)."""
    if unlisted is not None and not isinstance(exc, FileNotFoundError):
        unlisted.append(f"{folder} ({exc.strerror or exc})")


def _workshop(session: Session, library: Path, apps: dict[str, tuple[str | None, dict[str, str]]],
              unlisted: list[str] | None = None) -> tuple[list[Finding], int, int]:
    """(Workshop items in this library with programs, scripts or
    password-protected zips in them, how many items there are no scan
    records for, how many have files whose kind isn't known).

    A file counts as a program or script by its name, or by its first bytes
    as the scan recorded them (filekind.py): a program renamed "texture.dat",
    or a Linux one with no extension, is one too. A file whose first bytes
    the scan hasn't recorded (scanned before Ensign recorded them, or
    unreadable) can't be told from data that way, so its item is counted
    as not fully checked, and still listed if its names show code.

    No walk of its own: what's in each item comes from your scans' records
    (the files table), which every file the scan saw is in. So nothing is
    skipped, and an item's ID comes from its files' content (SHA-256), so
    a re-download or a moved library doesn't make it new. An item on disk
    with no records at all is outside what your scans cover (not in
    scan_targets, or excluded), and is only counted."""
    content = library / "steamapps" / "workshop" / "content"
    found: list[Finding] = []
    try:
        app_dirs = sorted(d for d in content.iterdir()
                          if _number(d.name) and not d.is_symlink() and is_dir_or_raise(d))
    except OSError as exc:
        _note_unlisted(unlisted, content, exc)
        return found, 0, 0
    records: dict[tuple[str, str], list[tuple[str, str, str | None]]] = {}
    base = str(content)
    for filepath, digest, kind in session.query(FileRecord.filepath, FileRecord.file_hash,
                                                FileRecord.file_kind).filter(
            path_under(FileRecord.filepath, base)):
        parts = Path(filepath).relative_to(content).parts
        if len(parts) >= 3:
            records.setdefault((parts[0], parts[1]), []).append(("/".join(parts[2:]), digest or "", kind))
    uncovered = unknown = 0
    for app in app_dirs:
        game = apps.get(app.name, (None, {}))[0] or f"app {app.name}"
        try:
            items = sorted(d for d in app.iterdir() if _number(d.name) and not d.is_symlink() and is_dir_or_raise(d))
        except OSError as exc:   # its items can't be checked: named, and what was found there is kept
            _note_unlisted(unlisted, app, exc)
            continue
        updated = _workshop_updated(library, app.name) if items else {}
        for item in items:
            files = records.get((app.name, item.name))
            if not files:
                uncovered += 1
                continue
            # Records can outlive a file (until purge-missing): only what's there now.
            # One that can't be reached may still be there, so it stays.
            files = [(rel, digest, kind) for rel, digest, kind in files if not is_gone(item / rel)]
            if any(kind is None for _, _, kind in files):
                unknown += 1
            archives = {rel: _locked_zip(item / rel) for rel, _, kind in files
                        if _suffix(rel) == ".zip" or kind == filekind.ZIP}
            program = {rel for rel, _, kind in files if _suffix(rel) in PROGRAMS or kind == filekind.PROGRAM}
            script = {rel for rel, _, kind in files if _suffix(rel) in SCRIPTS or kind == filekind.SCRIPT}
            by_bytes = {rel for rel, _, kind in files
                        if kind in (filekind.PROGRAM, filekind.SCRIPT) and _suffix(rel) not in CODE}
            code = sorted((rel, digest) for rel, digest, _ in files
                          if rel in program or rel in script or (rel in archives and archives[rel] is not False))
            if not code:
                continue
            fingerprint = hashlib.sha1("".join(f"{rel}\0{digest}\0" for rel, digest in code)
                                       .encode("utf-8", "surrogateescape")).hexdigest()[:12]

            programs = [f"{rel} (a program by its contents, not its name)" if rel in by_bytes else rel
                        for rel, _ in code if rel in program]
            scripts = [f"{rel} (a script by its contents, not its name)" if rel in by_bytes else rel
                       for rel, _ in code if rel in script and rel not in program]
            locked = [rel for rel, _ in code if archives.get(rel) is True]
            unreadable = [rel for rel, _ in code if rel in archives and archives[rel] is None]
            when = f" (updated {updated[item.name]})" if item.name in updated else ""
            detail = [f"Workshop item {item.name}{when}",
                      f"    {printable(os.fsdecode(item))}",
                      f"    https://steamcommunity.com/sharedfiles/filedetails/?id={item.name}"]
            if programs:
                detail += [f"    {line}" for line in _listed("Programs:", programs)]
            if scripts:
                detail += [f"    {line}" for line in _listed("Scripts:", scripts)]
            if locked:
                detail += [f"    {line}" for line in _listed("Password-protected archives:", locked)]
            if unreadable:
                detail += [f"    {line}" for line in _listed("Archives Ensign couldn't open to check:",
                                                             unreadable)]
            found.append(Finding(f"workshop-{app.name}-{item.name}-{fingerprint}", "workshop", app.name, game,
                                 detail, str(library)))
    return found, uncovered, unknown


# ----------------------------------------------------------------------
# The watch
# ----------------------------------------------------------------------

def _manifest_path(library: Path, home: Path, depot: str, manifest: str) -> Path | None:
    name = f"{depot}_{manifest}.manifest"
    for cache in [library / "depotcache", *(home / r / "depotcache" for r in steam._ROOTS)]:
        if (cache / name).is_file():
            return cache / name
    return None


def watch(engine: Engine, home: Path) -> Coverage:
    """Look at Steam now: record each installed depot's build, note what's
    worth a look since last time, and refresh the Workshop findings from
    your scans' records. Returns what couldn't be checked, for the note
    under the list: Workshop items your scans have no records for, and
    depots whose build record couldn't be read or compared."""
    unread_lists: list[str] = []
    libs = libraries(home, unread_lists)
    seen_libs = {str(lib) for lib in libs}
    with Session(engine) as session:
        snapshots = {(r.appid, r.depot): r for r in session.query(SteamSnapshot)}
        pending = {r.key: r for r in session.query(SteamPending)}
        logged = history.steam_ids(session)

        def listed(row: SteamPending) -> None:
            """A new finding: its row, and a steam line the first time this ID
            is listed (in the same transaction)."""
            session.add(row)
            if row.key not in logged:
                logged.add(row.key)
                history.steam(session, key=row.key, library=row.library or "",
                              detail=f"{_KIND.get(row.kind, row.kind)}: {row.game or 'app ' + row.appid} "
                                     f"(app {row.appid})\n{row.detail}")

        installed: set[str] = set()
        workshop: dict[str, Finding] = {}
        unlisted_workshop: set[str] = set()
        coverage = Coverage(lists=unread_lists)
        for library in libs:
            broken: list[str] = []
            noted = len(coverage.lists)
            apps = _apps(library, broken, coverage.lists)
            if len(coverage.lists) > noted:   # can't be listed: like a drive not mounted, it says nothing
                seen_libs.discard(str(library))
            for appid in broken:   # kept as installed, and said so
                if appid not in apps:
                    installed.add(appid)
                    coverage.unread.append(f"app {appid}: Steam's record of the game (appmanifest_"
                                           f"{appid}.acf) can't be read")
            for appid, (name, depots) in apps.items():
                installed.add(appid)
                game = name or f"app {appid}"
                known = [r for (a, _d), r in snapshots.items() if a == appid]
                for row in known:
                    row.library = str(library)
                if name and known and known[0].game and known[0].game != name:
                    key = f"rename-{appid}-{hashlib.sha1(game.encode('utf-8', 'replace')).hexdigest()[:12]}"
                    if key not in pending:
                        pending[key] = SteamPending(key=key, kind="rename", appid=appid, game=game,
                                                    library=str(library),
                                                    detail=f"Renamed: it was called {printable(known[0].game)}.")
                        listed(pending[key])
                if name:   # no name in the appmanifest: keep the one we had, so it's no "rename"
                    for row in known:
                        row.game = name
                for depot, manifest in depots.items():
                    row = snapshots.get((appid, depot))
                    if row is not None and row.manifest == manifest:
                        continue   # unchanged since last time: nothing to read
                    # Not compared, and so not shown as "nothing worth a look": it's
                    # listed as not checked. The row keeps the last build, so it's
                    # tried again next time.
                    unread = f"{game} (app {appid}), depot {depot}, build {manifest}"
                    path = _manifest_path(library, home, depot, manifest)
                    if path is None:
                        coverage.unread.append(f"{unread}: Steam's record of the build isn't there")
                        continue
                    data = steam.read_file(path, steam._MAX_MANIFEST)
                    try:
                        if data is None:
                            raise ValueError("can't be read, or too large")
                        files, code, encrypted = _snapshot(data)
                    except (ValueError, struct.error) as e:
                        log.warning("can't read Steam manifest %s: %s", printable(path), e)
                        coverage.unread.append(f"{unread}: Steam's record of the build can't be read")
                        continue
                    if row is None:   # first sight: record it, nothing to compare with yet
                        row = SteamSnapshot(appid=appid, depot=depot, manifest=manifest, game=name,
                                            library=str(library), files=files, code=json.dumps(code))
                        session.add(row)
                        snapshots[(appid, depot)] = row
                        continue
                    try:
                        old_code = json.loads(row.code or "{}")
                    except ValueError:
                        old_code = {}
                    reasons = compare(row.files, old_code, files, code, encrypted)
                    if encrypted:
                        # No names: whether it adds or changes code can't be told, so
                        # it's listed until looked at, never taken as "nothing to see".
                        reasons = [["Steam's record of this build has its file names encrypted, so Ensign "
                                    "couldn't tell whether it adds or changes programs or scripts."]]
                    key = f"update-{appid}-{depot}-{manifest}"
                    if reasons and key not in pending:
                        pending[key] = SteamPending(key=key, kind="update", appid=appid, game=game,
                                                    library=str(library),
                                                    detail="\n".join([f"Depot {depot}, build {manifest}:",
                                                                      *(f"    {line}" for reason in reasons
                                                                        for line in reason)]))
                        listed(pending[key])
                    row.manifest, row.files, row.code = manifest, files, json.dumps(code)
                    row.game = name or row.game
                    row.seen_at = utcnow()
            noted = len(coverage.lists)
            items, missing, unknown = _workshop(session, library, apps, coverage.lists)
            if len(coverage.lists) > noted:   # its Workshop items can't be listed: keep what was found
                unlisted_workshop.add(str(library))
            for f in items:
                workshop[f.key] = f
            if missing:
                coverage.workshop[str(library)] = missing
            if unknown:
                coverage.kinds[str(library)] = unknown

        def gone(library: str | None, appid: str) -> bool:
            """No longer installed, as far as can be seen: its library is here
            and lists no such game. A library that isn't (a drive not mounted)
            says nothing, so what was found there is kept."""
            return library in seen_libs and appid not in installed

        # Workshop findings are what's there now (in the libraries that are
        # here); the others stay until acknowledged, or the game is gone.
        for key, row in list(pending.items()):
            # A Workshop row with no library is from the first version of the watch
            # (old ID, old layout): Workshop findings are worked out again every run,
            # so it goes unless it's still current.
            if (row.kind == "workshop" and (row.library is None or row.library in seen_libs)
                    and row.library not in unlisted_workshop and key not in workshop) or \
                    (row.kind != "workshop" and gone(row.library, row.appid)):
                session.delete(row)
                del pending[key]
        for key, f in workshop.items():
            if key not in pending:
                pending[key] = SteamPending(key=key, kind="workshop", appid=f.appid, game=f.game,
                                            library=f.library, detail="\n".join(f.detail))
                listed(pending[key])
            else:   # what's there now, in the current layout
                pending[key].detail, pending[key].game = "\n".join(f.detail), f.game
        for row in list(snapshots.values()):
            if gone(row.library, row.appid):
                session.delete(row)
        session.commit()
    return coverage


def open_findings(engine: Engine, decisions: Engine | None = None) -> list[Finding]:
    """What's listed and not acknowledged. decisions: where acknowledgments
    are read from (a protected run's are root's; the same engine otherwise)."""
    with Session(decisions or engine) as session:
        acked = {key for (key,) in session.query(SteamAcknowledged.key)}
    with Session(engine) as session:
        rows = session.query(SteamPending).order_by(SteamPending.kind, SteamPending.game,
                                                    SteamPending.key).all()
        # Only IDs in the form Ensign writes: the list goes into a command you
        # may paste with sudo, and this table is in a database you (and so,
        # anything running as you) can write.
        return [Finding(r.key, r.kind, r.appid, r.game or f"app {r.appid}", (r.detail or "").split("\n"))
                for r in rows if r.key not in acked and valid_key(r.key)]


def acknowledge(decisions: Engine, keys: list[str]) -> int:
    """Record keys as looked at. Returns how many were new."""
    added = 0
    with Session(decisions) as session:
        have = {k for (k,) in session.query(SteamAcknowledged.key)}
        for key in dict.fromkeys(keys):
            if key not in have:
                session.add(SteamAcknowledged(key=key))
                added += 1
        session.commit()
    return added


_KIND = {"workshop": "Workshop item carries code", "update": "Update worth a look", "rename": "Game renamed"}
_WHY = {"workshop": "Workshop items are uploaded by anyone and not reviewed like a game's own build; "
                    "static content (wallpapers, maps, music) shouldn't need programs or scripts.",
        "update": "Games have turned malicious through an update (BlockBlasters); a small update that "
                  "adds or changes code is the shape to look at.",
        "rename": "A game renamed and then updated is how one malicious game reached players (Beyond The Dark)."}


def uncovered_note(coverage: Coverage) -> None:
    """What the watch couldn't check: Workshop items the scans have no
    records for, or whose files' kinds aren't known, and depots whose build
    it couldn't compare."""
    from rich import print as rprint

    from .fsutil import print_unwrapped, shown
    from rich.console import Console
    width = max(40, Console().width - 1)
    if coverage.lists:
        note = ("Not checked: Steam's list of your libraries, or a library it lists, can't be read, so "
                "the games and Workshop items there weren't looked at:")
        rprint("")
        for line in textwrap.wrap(note, width - 2, break_long_words=False):
            rprint(f"  [dim]{line}[/dim]")
        for line in coverage.lists:
            print_unwrapped(f"    [dim]{shown(line)}[/dim]")
    if coverage.unread:
        count = len(coverage.unread)
        note = (f"Not checked: {count} game depot{'s' if count != 1 else ''} whose build Ensign couldn't "
                f"read from Steam's record, so an update to {'them' if count != 1 else 'it'} can't be "
                f"looked at:")
        rprint("")
        for line in textwrap.wrap(note, width - 2, break_long_words=False):
            rprint(f"  [dim]{line}[/dim]")
        for line in coverage.unread:
            print_unwrapped(f"    [dim]{shown(line)}[/dim]")
    for library, count in sorted(coverage.workshop.items()):
        note = (f"Not checked: {count} Workshop item{'s' if count != 1 else ''} in this Steam library "
                f"{'aren' if count != 1 else 'isn'}'t in your scans' records (outside scan_targets, or "
                f"excluded, or added since the last scan):")
        rprint("")
        for line in textwrap.wrap(note, width - 2, break_long_words=False):
            rprint(f"  [dim]{line}[/dim]")
        print_unwrapped(f"    [dim]{shown(library)}[/dim]")
    for library, count in sorted(coverage.kinds.items()):
        note = (f"Not fully checked: {count} Workshop item{'s' if count != 1 else ''} in this Steam library "
                f"{'have' if count != 1 else 'has'} files whose first bytes Ensign hasn't recorded (scanned "
                f"before it recorded them, or unreadable), so a program named like data would be missed "
                f"there. The next scan of them records it:")
        rprint("")
        for line in textwrap.wrap(note, width - 2, break_long_words=False):
            rprint(f"  [dim]{line}[/dim]")
        print_unwrapped(f"    [dim]{shown(library)}[/dim]")


def report(findings: list[Finding], uncovered: Coverage | None = None) -> None:
    """The section printed at the end of a scan, and by `ensign-scan steam`."""
    from rich import print as rprint

    from .commands import prefix
    from .fsutil import print_unwrapped, shown
    if not findings:
        if uncovered:
            rprint("\n=== STEAM ===")
            uncovered_note(uncovered)
        return
    from rich.console import Console
    width = max(40, Console().width - 1)
    rprint(f"\n=== STEAM: WORTH A LOOK ({len(findings)}) ===")
    rprint("Ensign read Steam's files only. Each of these is a reason to look, not a verdict.")
    for kind in ("update", "rename", "workshop"):
        group = [f for f in findings if f.kind == kind]
        if not group:
            continue
        # Each kind's heading, then its findings nested under it: the game
        # one step in, what was found about it another two.
        heading = f"{_KIND[kind]} ({len(group)}): {_WHY[kind]}"
        rprint("")
        for i, line in enumerate(textwrap.wrap(heading, width - 2, break_long_words=False)):
            if i == 0:
                rprint(f"  [bold]{_KIND[kind]}[/bold]{line[len(_KIND[kind]):]}")
            else:
                rprint(f"  {line}")
        for f in group:
            print_unwrapped(f"\n    {shown(f.game)} (app {f.appid})")
            for line in f.detail:
                print_unwrapped(f"        {shown(line)}")
            print(f"        ID: {shown(f.key)}")
    if uncovered:
        uncovered_note(uncovered)
    keys = " ".join(f.key for f in findings)
    if _PROTECTED:
        rprint("\n  Looked at them? Your decisions are protected, so acknowledging needs sudo:")
        print_unwrapped(f"    sudo {shown(prefix().removeprefix('sudo '))} --protected acknowledge-steam {keys}")
        note = trust.sudo_note()
        if note:
            rprint(f"  {shown(note.lstrip())}")
    else:
        rprint("\n  Looked at one? Acknowledge it and it's not listed again (until it changes):")
        print(f"    {shown(prefix())} acknowledge-steam ID ...   or, for all of them:   "
              f"{shown(prefix())} acknowledge-steam --all")

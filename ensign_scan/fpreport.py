"""--clamav-report: a report for ClamAV, ready to submit.

Two kinds, one for each of ClamAV's forms:

- a false-positive report (the default), for a file ClamAV flags that you
  believe is harmless;
- a malware report (--malware), for a file ClamAV calls clean that you
  believe is malware: the malware form is for what ClamAV misses, so a
  file it already flags is sent back to the first kind.

On screen, the warning comes first: submitting sends the whole file to
Cisco, who keep it. The file is checked for personal information
(personal.py) and the result is part of that warning.

The false-positive report:

When ClamAV flags a file you're sure is harmless, ClamAV wants to hear about
it, so the signature can be fixed for everyone. Its form (and its clamsubmit
tool) asks for the file itself and the signature name. This prepares the
rest, and leaves the submitting to you:

1. The file is hashed again: the report is about the exact content that was
   flagged, never whatever the file has become since.
2. It is scanned again with the current signatures. If ClamAV no longer
   flags it, it has already been fixed and there is nothing to report.
3. A signature ending in .UNOFFICIAL isn't ClamAV's -- it comes from a
   third-party signature set -- so you're pointed at that set's provider
   instead.
4. The report text goes to a file in Ensign's data folder. It holds the
   signature name, hashes, size, file type and ClamAV versions, and no file
   name, path, username or hostname (and is checked for those, as
   --diagnostics is).
5. The file to attach is named on screen only. It is never copied: if the
   detection were real, a copy would be a second piece of malware.

Submitting sends the file's whole contents to Cisco. Ensign never submits
anything itself.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

from rich import print
from sqlalchemy.orm import Session

from .config import HOME
from .diagnostics import _scrub
from .fsutil import NotScannable, human_size, open_for_scan, print_unwrapped, shell_quote, shown
from .models import FileRecord, ScanStatus, utcnow

FORM_URL = "https://www.clamav.net/reports/fp"
MALWARE_FORM_URL = "https://www.clamav.net/reports/malware"
# Folders where a file is likely to be personal. A warning, not a block.
_PERSONAL = ("Documents", "Desktop", "Pictures", "Videos", "Music", "Downloads")


def _hashes(fd: int) -> tuple[str, str]:
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    offset = 0
    while chunk := os.pread(fd, 1 << 20, offset):
        sha.update(chunk)
        md5.update(chunk)
        offset += len(chunk)
    return sha.hexdigest(), md5.hexdigest()


def _unreadable(path: Path, exc: OSError) -> None:
    """A read that failed after the file opened (a disk error, say): no
    report for this file, said with the reason, and the other paths go on."""
    print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign couldn't read it just now: "
                    f"{shown(exc.strerror or exc)}.")


def _mime_type(fd: int) -> str:
    """The file's type as a MIME type only (`file --mime-type`), from its
    first bytes piped in: plain `file` can print document metadata such as
    authors and titles, which may be personal."""
    from .trust import clean_env, system_command
    file_cmd, why = system_command("file")   # the system's own, never one earlier in your PATH
    if file_cmd is None:
        return f"unknown ({why})"
    try:
        head = os.pread(fd, 4 << 20, 0)
        result = subprocess.run([file_cmd, "--brief", "--mime-type", "-"], input=head,
                                capture_output=True, timeout=30, env=clean_env())
        kind = result.stdout.decode("ascii", "replace").strip()
        return kind if result.returncode == 0 and kind else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown (the 'file' command isn't available)"


def _personal_folder(path: Path) -> str | None:
    for name in _PERSONAL:
        folder = HOME / name
        if path == folder or folder in path.parents:
            return name
    return None


def _rescan(scanner, fd: int, path: Path, size: int):
    """Scan the open file again with the current signatures, the way a scan
    would: clamscan, with ClamAV's limits lifted or raised (clamd.py). Never clamd: its
    "OK" can hide a scan it cut short, and a malware report says ClamAV
    doesn't detect the file."""
    scanner.prepare_clamd()
    return scanner.run_clamscan([fd], f"clamscan for a report: {path}")[fd], "clamscan, whole file"


def _evidence(path: Path, sha256: str, threat: str) -> tuple[list[str], list[str], list[str]]:
    """What the package manager and Steam say about the file, asked now rather
    than taken from stored evidence, so the report says what's true today.

    Returns (report lines, draft sentences for the "why", cautions for the
    screen). The game or package name is in the report on purpose: a file in
    a game folder is usually unique to that game, and the name is what lets
    ClamAV's analysts find it. A draft is only offered when the evidence
    supports it, and never for a known malware family's name. The facts come
    from triage.origin(), so triage and the report never disagree."""
    from . import pkgdb, steam
    from .explanations import known_family

    lines: list[str] = []
    draft: list[str] = []
    cautions: list[str] = []
    family = known_family(threat)
    if family:
        cautions.append(f"ClamAV names a known malware family ({family}). False positives under "
                        f"such names are rare: real malware has shipped inside official game builds "
                        f"and packages.")
    from .triage import origin
    for found in origin(path, sha256):
        label = "Package:" if found.source == "package" else "Steam:"
        lines.append(f"{label:<18}{found.summary}")
        if found.verdict == pkgdb.FROM_PACKAGE:
            draft.append(f"The file is part of the {found.subject} package ({found.backend}), "
                         f"unchanged from what that package installed.")
        elif found.verdict == pkgdb.MODIFIED:
            cautions.append(f"It differs from what the {found.subject} package installed, so it "
                            f"isn't the file the package shipped.")
        elif found.verdict == steam.MATCH:
            draft.append(f"The file is part of {found.subject}, installed by Steam, and matches "
                         f"Steam's record of the game's current build.")
        elif found.verdict == steam.DIFFERS:
            cautions.append(f"Steam's record of {found.subject} lists this file with other contents, "
                            f"so it isn't the file Steam shipped (a pending update can cause this too).")
        elif found.verdict == steam.WORKSHOP:
            draft.append(f"The file is part of a Steam Workshop item for {found.subject}.")
    if family or cautions:
        draft = []   # nothing that argues for a false positive when the checks point the other way
    return lines, draft, cautions


def _first_flagged(engine, sha256: str):
    """When Ensign first saw ClamAV flag this exact content, under any name
    and in any copy, or None."""
    from sqlalchemy import func

    from .models import CLAMAV_ENGINES, Finding
    try:
        with Session(engine) as session:
            return (session.query(func.min(Finding.first_seen))
                    .filter(Finding.content_hash == sha256, Finding.engine.in_(CLAMAV_ENGINES)).scalar())
    except Exception:  # an older database, say: the date is a nicety
        return None


def make_report(scanner, config, path_text: str) -> Path | None:
    """Prepare the report for one flagged file. Returns where it was written,
    or None (with the reason on screen) if there's nothing to report."""
    path = Path(path_text)
    with Session(scanner.engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
        if record is None:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign has no record of "
                            f"this file. Scan it first.")
            return None
        status, stored, threat, result = (record.scan_status, record.file_hash,
                                          record.threat_name, record.scan_result or "")
        from .findings import signatures
        others = [name for name, _engine in signatures(session, [record])[record.id] if name != threat]
    if status not in (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value):
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Only a file ClamAV flagged "
                        f"can be reported as a false positive; this one is recorded as '{shown(status)}'.")
        return None
    from .scanner import SWEEP_HASH_MARK, SWEEP_HIT_PREFIX, sweep_hit_places
    if result.startswith(SWEEP_HIT_PREFIX):
        # Where the sweep found this signature: a file can have several.
        where = sweep_hit_places(result).get(threat or "", "")
        hit = _SLICE_HIT.match(where)
        if hit:
            return _slice_report(scanner, config, path, stored, threat,
                                 int(hit["start"]), int(hit["end"]), int(hit["size"]))
        if SWEEP_HASH_MARK in where:
            how = ("The file's hash matches one of ClamAV's hash signatures. That needs the whole "
                   "file, and it's too large for ClamAV to scan whole")
        elif "by YARA" in where:
            how = ("YARA found this, using Ensign's translation of a ClamAV signature that depends "
                   "on positions in the whole file, so a part cut from it wouldn't trigger it either. "
                   "The file is too large for ClamAV to scan whole")
        else:
            how = "The sweep found this, in a slice of a file too large for ClamAV to scan whole"
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  {shown(how)}, so ClamAV couldn't "
                        f"reproduce the detection from the file. The signature name and where it "
                        f"matched are in the file's details, in the infected list at the end of a "
                        f"scan.")
        return None

    try:
        fd, st = open_for_scan(path)
    except (OSError, NotScannable) as exc:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign can't open it: {shown(exc)}.")
        return None
    try:
        if _refuse_not_yours(path, st):
            return None
        sha256, md5 = _hashes(fd)
        if sha256 != stored:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  This file has changed "
                            f"since it was scanned, so it isn't the content ClamAV flagged. Scan it "
                            f"again first.")
            return None
        try:
            outcome, how = _rescan(scanner, fd, path, st.st_size)
        except OSError as exc:  # clamscan couldn't be run, say
            outcome, how = None, f"clamscan couldn't be run ({exc})"
        mime = _mime_type(fd)
    except OSError as exc:
        _unreadable(path, exc)
        return None
    finally:
        os.close(fd)

    if outcome is None:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  It couldn't be scanned "
                        f"again: {shown(how)}.")
        return None
    if outcome.status == ScanStatus.CLEAN:
        print_unwrapped(f"[green]Nothing to report:[/green] {shown(path)}\n  ClamAV no longer flags "
                        f"this file with its current signatures: the false positive has already "
                        f"been fixed. Ensign's next scan updates its record.")
        return None
    if outcome.status != ScanStatus.INFECTED:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Scanning it again didn't "
                        f"give a clear answer ({shown(outcome.raw[-120:])}).")
        return None
    current = outcome.threat_name or "Unknown"
    changed_name = current != threat
    if current.endswith(".UNOFFICIAL"):
        print_unwrapped(f"[yellow]Not a ClamAV signature:[/yellow] {shown(current)}\n  Names ending "
                        f"in .UNOFFICIAL come from a third-party signature set installed alongside "
                        f"ClamAV's own, which ClamAV can't fix. Report it to whoever provides that "
                        f"set (its files are in ClamAV's signature folder).")
        return None
    found = _cleared(path, sha256)
    if found is None:
        return None

    version = getattr(scanner.clamd, "version_string", lambda: None)() or "unknown"
    when = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "ClamAV false positive report",
        "",
        f"Signature name:   {current}",
        f"SHA-256:          {sha256}",
        f"MD5:              {md5}",
        f"File size:        {st.st_size:,} bytes"
        + (f" ({human_size(st.st_size)})" if st.st_size >= 1024 else ""),
        f"File type:        {mime}",
        f"ClamAV version:   {version}",
        f"Detected by:      {how}, checked again {when}",
    ]
    if changed_name:
        lines.append(f"Earlier name:     {threat} (newer signatures name it {current})")
    package_lines, draft, cautions = _evidence(path, sha256, current)
    lines += package_lines
    first = _first_flagged(scanner.engine, sha256)
    if first is not None:
        lines.append(f"First flagged:    {first:%Y-%m-%d} (this exact content)")
    lines += _where_matched(scanner, current, path, st.st_size, sha256=sha256)
    lines += ["", "Why I believe this is a false positive:"]
    if draft:
        lines += ["  <A starting point, drafted from the package manager's and Steam's records.",
                  "   Check it, then add in your own words what the file is and where it came from.>"]
        lines += [f"  {sentence}" for sentence in draft]
    else:
        lines += ["  <In your own words: what the file is, and where it came from -- which",
                  "   program, game or download it belongs to.>"]
    lines += ["", "This report contains no file name, path, username or hostname."]
    out = _save(config, path, f"false-positive-{sha256[:12]}.txt", lines)
    if out is None:
        return None

    _warning(path, malware=False, found=found)
    print(f"\n[bold]ClamAV false positive report: {shown(current)}[/bold]")
    if changed_name:
        print(f"  [dim]Newer signatures name it {shown(current)} (it was {shown(threat)}).[/dim]")
    print_unwrapped(f"  Report: {shown(out)}")
    if cautions:
        print("  [bold yellow]Before you submit:[/bold yellow] Ensign's checks point the other way.")
        for caution in cautions:
            print_unwrapped(f"  [yellow]![/yellow] {shown(caution)}")
        print("    A report says you've checked the file is safe. If you're not sure, don't send it.")
    if others:
        print_unwrapped(f"  [yellow]![/yellow] This file is also flagged by {shown(', '.join(others))}. "
                        f"ClamAV's form takes one signature name, so if they're false positives "
                        f"too, submit the same file once for each. The file stays flagged until "
                        f"every one is allowed or fixed.")
    print("  To submit it:")
    print(f"    1. Open {FORM_URL}")
    print_unwrapped(f"    2. Attach the file itself: {shown(path)}")
    print("       (named here only: the report doesn't contain it)")
    print("    3. Paste the report's details into the form, and say in your own")
    print("       words why it's a false positive.")
    sig = shell_quote(current)
    print_unwrapped(f"  Or with ClamAV's own tool: clamsubmit -p {shown(shell_quote(str(path)))} "
                    f"-V {shown(sig)} -N 'Your name' -e 'you@example.com'")
    return out


def _where_matched(scanner, name: str, path: Path, size: int, data: bytes | None = None,
                   sha256: str | None = None) -> list[str]:
    """Report lines on which signature it is and where it matched, from
    triage's lookup. Offsets only: the file itself goes with the report.
    `data`: a sample cut from the file, searched instead (offsets are then
    within the sample). `sha256`: the content the report is about; if the
    file no longer has it, no offsets are given."""
    from . import sigmatch
    try:
        sig = sigmatch.locate(scanner._rules_db_dir(), name, path, size, data=data, sha256=sha256,
                              memory_percent=scanner.config.yara_memory_percent)
    except Exception:   # an extra; never a reason to fail the report
        return []
    if not sig.found:
        return []
    lines = [f"Signature kind:   {sig.kind}, from {Path(sig.database or '?').name}"]
    if sig.note == sigmatch.CHANGED:
        return lines + ["Matched at:       not given: the file changed while it was being searched"]
    found = []
    for part in sig.parts:
        if not part.matches:
            continue
        offsets = ", ".join(f"{m.offset:,}" for m in part.matches[:3])
        more = f" (and {part.total - 3:,} more)" if part.total > 3 else ""
        if part.kind == "hash":
            where = "the whole file"
        elif part.kind == "section":
            where = f"{part.matches[0].preview} at byte {part.matches[0].offset:,}"
        else:
            where = f"byte {offsets}{more}"
        found.append(f"part {part.index}: {where}" if part.index is not None else where)
    if found:
        lines.append(f"Matched at:       {'; '.join(found)}")
    if sig.expression is not None and sig.holds is not None:
        lines.append(f"Expression:       {sig.expression} ({'holds' if sig.holds else 'does not hold'} on "
                     f"the raw file)")
    return lines


def _save(config, path: Path, name: str, lines: list[str]) -> Path | None:
    """Write the report, readable by you only. None (said on screen) if it can't be."""
    text = _scrub("\n".join(lines)) + "\n"
    folder = Path(config.data_dir) / "clamav-reports"
    out = folder / name
    try:
        folder.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  The report couldn't be "
                        f"saved to {shown(folder)}: {shown(exc.strerror or exc)}. If an earlier "
                        f"run used sudo, that folder may belong to root: remove it with sudo, "
                        f"then try again without sudo.")
        return None
    return out


def invoking_uid() -> int:
    """Who Ensign runs for: under sudo, the user who ran sudo."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        return int(os.environ["SUDO_UID"])
    return os.getuid()


def _people_homes() -> dict[str, int]:
    """{home folder: uid} for root and every account for a person: uid at
    or above UID_MIN (/etc/login.defs, 1000 by default), not nobody. System
    accounts are left out: on Debian, "bin" has /bin as its home, and the
    programs there are what packages installed, not anyone's files. (Their
    own files, a service's data, are still refused by owner.)"""
    import pwd

    from .clamd import system_uid_min
    uid_min = system_uid_min()
    homes: dict[str, int] = {}
    for entry in pwd.getpwall():
        person = entry.pw_uid == 0 or (entry.pw_uid >= uid_min and entry.pw_uid != 65534)
        if person and entry.pw_dir and entry.pw_dir.rstrip("/"):
            homes.setdefault(entry.pw_dir.rstrip("/"), entry.pw_uid)
    return homes


def not_yours(path: Path, owner: int, invoker: int | None = None, homes: dict[str, int] | None = None) -> str | None:
    """Whose the file is, when it isn't the invoking user's to send, else None.

    Yours: a file you own. Also a file root owns outside anyone's home
    folder: what a package or the system installed, public software. Not
    yours: a file another user owns (a service's data, say: a database's
    files hold other people's records), or anything in another user's home
    folder or root's, whoever owns it. With sudo, Ensign can read them all;
    reading isn't the right to hand them to Cisco, who keep them for good.

    homes: {home folder: its user's uid}, root's and people's (_people_homes)
    when not given (tests give their own)."""
    import pwd
    invoker = invoking_uid() if invoker is None else invoker
    if homes is None:
        homes = _people_homes()
    if owner != invoker and owner != 0:
        try:
            return pwd.getpwuid(owner).pw_name
        except KeyError:
            return f"user {owner}"
    real = os.path.realpath(path)
    for home, uid in homes.items():
        if uid != invoker and (real == home or real.startswith(home + "/")):
            try:
                return pwd.getpwuid(uid).pw_name
            except KeyError:
                return f"user {uid}"
    return None


def _refuse_not_yours(path: Path, st: os.stat_result) -> bool:
    """Say so and return True when the file isn't the invoking user's to send."""
    whose = not_yours(path, st.st_uid)
    if whose is None:
        return False
    print_unwrapped(f"[bold red]No report:[/bold red] {shown(path)}\n  {shown(not_yours_line(whose))} "
                    f"If it's a false positive, its owner can report it. {_NOT_SENT}")
    return True


def not_yours_line(whose: str) -> str:
    """The sentence the lists and report say for another user's file."""
    return (f"It belongs to {whose}, not you: Ensign can read it, but that isn't the right to send "
            f"it to anyone.")


# What to do instead, when no report is prepared for a file.
_NOT_SENT = ("Submitting hands the file to Cisco, who keep it indefinitely, and a file can't be sent "
             "with parts taken out. To ask about the detection without sending the file, look its "
             "SHA-256 up (VirusTotal's search sends only the hash), or name the signature and the "
             "hash on ClamAV's mailing list.")


def _cleared(path: Path, sha256: str, sample: bytes | None = None):
    """The personal-information check of what would be submitted (the file,
    or the sample cut from it), or None, with the reason on screen, when no
    report should be prepared: it holds a credential or something of yours,
    or it couldn't be checked. Submitting hands the content to Cisco, who
    keep it indefinitely, and there's no way to take part of a file out
    and still have the same file. A file personal by what it is (bynature:
    a search index, a browser profile...) is refused before its contents
    are read; a sample cut from one too."""
    from . import bynature, personal
    from .reports import personal_block
    nature = bynature.what(str(path))
    if nature is not None:
        print_unwrapped(f"[bold red]No report:[/bold red] {shown(path)}")
        personal_block(personal.warning(None, nature=nature), 2)
        print_unwrapped(f"  {_NOT_SENT}")
        return None
    if sample is not None:
        try:
            found = personal.check_bytes(sample)
        except OSError as exc:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Its sample couldn't be checked "
                            f"for personal information ({shown(personal.why_unchecked(exc))}), so it "
                            f"isn't prepared.")
            return None
    else:
        try:
            size = path.stat().st_size
            if size > 256 * 2**20:
                print(f"[dim]Checking all {human_size(size)} of it for personal information; "
                      f"this takes a moment…[/dim]")
            found = personal.check(path)
        except OSError as exc:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  It couldn't be checked "
                            f"for personal information ({shown(personal.why_unchecked(exc))}), so it "
                            f"isn't prepared.")
            return None
        if found.sha256 != sha256:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  It changed while it was "
                            f"being checked for personal information. Scan it again first.")
            return None
    if not found.keep_private():
        return found
    # The same red block the infected and allowed lists show, so it reads
    # the same wherever it's met.
    print_unwrapped(f"[bold red]No report:[/bold red] {shown(path)}")
    personal_block(personal.warning(found), 2)
    print_unwrapped(f"  {_NOT_SENT}")
    return None


def _warning(path: Path, malware: bool, found=None) -> None:
    """What submitting means, before anything else about the report.
    `found`: the personal check, when it was run already (on a sample)."""
    from . import personal
    print("\n[bold yellow]WARNING[/bold yellow]")
    print("[yellow]-------[/yellow]")
    print_unwrapped("[yellow]Submitting sends the file's whole contents to Cisco (ClamAV's owner). "
                    "Cisco keeps submissions off the open internet, but keeps them indefinitely: "
                    "treat it like handing the file to a stranger who keeps it forever.[/yellow]")
    print("[bold yellow]Don't submit anything with personal information in it.[/bold yellow]")
    claim = "it's malicious" if malware else "the file is harmless"
    print_unwrapped(f"[yellow]Only send what's yours to share: not other people's data, not your "
                    f"employer's or a client's files, nothing you aren't free to pass on. The report "
                    f"says you believe {claim}.[/yellow]")
    if found is not None and found.found:
        print_unwrapped(f"[bold red]! This file holds personal information: {shown(found.summary())}."
                        f"[/bold red]")
    elif found is not None:
        print_unwrapped(f"[dim]Ensign's quick check found none of what it looks for. "
                        f"{personal.CAVEAT}[/dim]")
    folder = _personal_folder(path)
    if folder:
        print_unwrapped(f"[yellow]! It's in your {folder} folder: make sure it's nothing personal.[/yellow]")
    print()
    print_unwrapped("ClamAV's form asks for your name and an email address. Tick its \"Do not publish "
                    "my name\" box to keep your name out of its public archives. Use an email "
                    "address that isn't tied to your Steam account or anything else of yours. "
                    "Don't use someone else's real address: make a new one.")
    if malware:
        print_unwrapped("The malware form also has a box for sharing the file with other antivirus "
                        "vendors. If it is malware, don't open or run it.")
    else:
        print_unwrapped("The false-positive form asks for the signature name: it's at the top of "
                        "the report.")


def make_malware_report(scanner, config, path_text: str) -> Path | None:
    """Prepare a malware report for a file ClamAV calls clean that you
    believe is malware. Returns where it was written, or None (with the
    reason on screen) if this isn't the report for it."""
    path = Path(path_text)
    with Session(scanner.engine) as session:
        record = session.query(FileRecord).filter(FileRecord.filepath == str(path)).first()
        if record is None:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign has no record of "
                            f"this file. Scan it first.")
            return None
        status, stored, threat, mismatch = (record.scan_status, record.file_hash, record.threat_name,
                                            record.format_mismatch)
    if status in (ScanStatus.INFECTED.value, ScanStatus.ALLOWED.value):
        print_unwrapped(f"[yellow]No malware report:[/yellow] {shown(path)}\n  ClamAV already flags "
                        f"this file ({shown(threat or '?')}). The malware form is for files ClamAV "
                        f"misses. If you believe it's harmless: {shown(_hint())} report {shown(shell_quote(str(path)))}")
        return None
    try:
        fd, st = open_for_scan(path)
    except (OSError, NotScannable) as exc:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign can't open it: {shown(exc)}.")
        return None
    try:
        if _refuse_not_yours(path, st):
            return None
        sha256, md5 = _hashes(fd)
        if stored and sha256 != stored:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  This file has changed "
                            f"since it was scanned. Scan it again first.")
            return None
        try:
            outcome, how = _rescan(scanner, fd, path, st.st_size)
        except OSError as exc:
            outcome, how = None, f"clamscan couldn't be run ({exc})"
        mime = _mime_type(fd)
    except OSError as exc:
        _unreadable(path, exc)
        return None
    finally:
        os.close(fd)
    if outcome is not None and outcome.status == ScanStatus.INFECTED:
        print_unwrapped(f"[yellow]No malware report:[/yellow] {shown(path)}\n  ClamAV flags it now "
                        f"({shown(outcome.threat_name or '?')}), with its current signatures: it "
                        f"already catches it. Ensign's next scan records it.")
        return None
    if outcome is None:
        checked = f"couldn't be checked again ({how})"
    elif outcome.status == ScanStatus.ERROR:
        checked = f"couldn't be checked again ({shown(outcome.raw[-80:])})"
    elif outcome.status == ScanStatus.CLEAN:
        checked = f"no detection ({how})"
    else:
        checked = f"not fully scanned: past one of ClamAV's limits ({shown(outcome.threat_name or outcome.raw[-80:])})"

    found = _cleared(path, sha256)
    if found is None:
        return None
    from .triage import origin
    version = getattr(scanner.clamd, "version_string", lambda: None)() or "unknown"
    when = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "ClamAV malware report (a file ClamAV doesn't detect)",
        "",
        f"SHA-256:          {sha256}",
        f"MD5:              {md5}",
        f"File size:        {st.st_size:,} bytes"
        + (f" ({human_size(st.st_size)})" if st.st_size >= 1024 else ""),
        f"File type:        {mime}",
        f"ClamAV version:   {version}",
        f"Checked again:    {checked}, {when}",
    ]
    for found in origin(path, sha256):
        label = "Package:" if found.source == "package" else "Steam:"
        lines.append(f"{label:<18}{found.summary}")
    if mismatch:
        lines.append(f"Named like:       a credential file, but isn't one ({mismatch})")
    lines += ["", "Why I believe this is malware:",
              "  <In your own words: what it did or what made you suspicious, and where it",
              "   came from -- which download, program, game or message it arrived with.>",
              "", "This report contains no file name, path, username or hostname."]
    out = _save(config, path, f"malware-{sha256[:12]}.txt", lines)
    if out is None:
        return None

    _warning(path, malware=True, found=found)
    print("\n[bold]ClamAV malware report (a file ClamAV doesn't detect)[/bold]")
    print_unwrapped(f"  Report: {shown(out)}")
    print("  To submit it:")
    print(f"    1. Open {MALWARE_FORM_URL}")
    print_unwrapped(f"    2. Attach the file itself: {shown(path)}")
    print("       (named here only: the report doesn't contain it)")
    print("    3. Paste the report's details into the Description field, and say")
    print("       in your own words why you believe it's malware.")
    print_unwrapped(f"  Or with ClamAV's own tool (it sends the file, without the description): "
                    f"clamsubmit -n {shown(shell_quote(str(path)))} -N 'Your name' -e 'you@example.com'")
    return out


_SLICE_HIT = re.compile(r"^in bytes (?P<start>\d+)-(?P<end>\d+) of (?P<size>\d+)$")


def _scan_sample(scanner, sample: bytes, path: Path, start: int, end: int):
    """(ClamAV's outcome, MIME type) for a sample held in memory: passed to
    clamscan through an in-memory file, as the sweep passes its slices.
    Never written to disk."""
    from . import clamd as clamd_mod
    scanner.prepare_clamd()
    run_as = clamd_mod.clamscan_user()
    mfd = os.memfd_create("ensign-sample", os.MFD_CLOEXEC)
    try:
        view, done = memoryview(sample), 0
        while done < len(sample):
            done += os.write(mfd, view[done:done + 64 * 2**20])
        if run_as is not None:
            os.fchown(mfd, run_as[0], run_as[1])
        os.fchmod(mfd, 0o400)
        outcome = scanner.run_clamscan([mfd], f"clamscan for a report: {path} [bytes {start}-{end}]",
                                       in_memory=True)[mfd]
        mime = _mime_type(mfd)
    finally:
        os.close(mfd)
    return outcome, mime


def _slice_report(scanner, config, path: Path, stored: str, threat: str | None,
                  start: int, end: int, size: int) -> Path | None:
    """A false-positive report for a file too large for ClamAV, which the
    sweep flagged in one slice. The slice is what's reported: clamscan flagged
    it as a file of its own, so it reproduces the detection, and it's what
    ClamAV's analysts need. Nothing is written but the report: the steps
    stream the slice from the file to clamsubmit."""
    try:
        fd, st = open_for_scan(path)
    except (OSError, NotScannable) as exc:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Ensign can't open it: {shown(exc)}.")
        return None
    try:
        if _refuse_not_yours(path, st):
            return None
        if st.st_size != size:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  This file has changed "
                            f"since it was swept. Scan it again first.")
            return None
        print(f"[dim]Hashing the whole file ({human_size(size)}) to make sure it's the content that "
              f"was flagged…[/dim]")
        sha256, md5 = _hashes(fd)
        if sha256 != stored:
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  This file has changed "
                            f"since it was swept. Scan it again first.")
            return None
        sample = bytearray()
        while len(sample) < end - start:
            chunk = os.pread(fd, min(64 * 2**20, end - start - len(sample)), start + len(sample))
            if not chunk:
                break
            sample += chunk
        sample = bytes(sample)
        mime = _mime_type(fd)
    except OSError as exc:
        _unreadable(path, exc)
        return None
    finally:
        os.close(fd)
    if len(sample) != end - start:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Bytes {start}-{end} couldn't "
                        f"be read.")
        return None
    try:
        outcome, sample_mime = _scan_sample(scanner, sample, path, start, end)
    except OSError as exc:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  The sample couldn't be "
                        f"scanned again: clamscan couldn't be run ({shown(exc)}).")
        return None
    if outcome.status == ScanStatus.CLEAN:
        print_unwrapped(f"[green]Nothing to report:[/green] {shown(path)}\n  ClamAV no longer flags "
                        f"this part of the file with its current signatures: the false positive has "
                        f"most likely been fixed. The next sweep updates the record.")
        return None
    if outcome.status != ScanStatus.INFECTED:
        print_unwrapped(f"[yellow]No report:[/yellow] {shown(path)}\n  Scanning the sample again "
                        f"didn't give a clear answer ({shown(outcome.raw[-120:])}).")
        return None
    current = outcome.threat_name or "Unknown"
    if current.endswith(".UNOFFICIAL"):
        print_unwrapped(f"[yellow]Not a ClamAV signature:[/yellow] {shown(current)}\n  Names ending "
                        f"in .UNOFFICIAL come from a third-party signature set, which ClamAV can't "
                        f"fix. Report it to whoever provides that set.")
        return None
    changed_name = current != threat
    sample_sha = hashlib.sha256(sample).hexdigest()
    found = _cleared(path, sample_sha, sample=sample)
    if found is None:
        return None
    sample_md5 = hashlib.md5(sample, usedforsecurity=False).hexdigest()
    length = len(sample)

    version = getattr(scanner.clamd, "version_string", lambda: None)() or "unknown"
    when = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "ClamAV false positive report (a sample cut from a file too large for ClamAV)",
        "",
        f"Signature name:   {current}",
        f"Sample:           bytes {start:,} to {end:,} of the file ({length:,} bytes). ClamAV can't "
        f"scan the whole file (it's over its 2 GiB limit); it flags this part on its own.",
        f"Sample SHA-256:   {sample_sha}",
        f"Sample MD5:       {sample_md5}",
        f"Sample type:      {sample_mime}",
        f"Whole file:       {size:,} bytes ({human_size(size)}), {mime}",
        f"Whole SHA-256:    {sha256}",
        f"Whole MD5:        {md5}",
        f"ClamAV version:   {version}",
        f"Detected by:      clamscan, on the sample alone, checked again {when}",
    ]
    if changed_name:
        lines.append(f"Earlier name:     {threat} (newer signatures name it {current})")
    package_lines, draft, cautions = _evidence(path, sha256, current)
    lines += package_lines
    first = _first_flagged(scanner.engine, sha256)
    if first is not None:
        lines.append(f"First flagged:    {first:%Y-%m-%d} (this exact content)")
    lines += [line.replace("Matched at:       ", "Matched at:       (in the sample) ")
              for line in _where_matched(scanner, current, path, length, data=sample)]
    lines += ["", "Why I believe this is a false positive:"]
    if draft:
        lines += ["  <A starting point, drafted from the package manager's and Steam's records.",
                  "   Check it, then add in your own words what the file is and where it came from.>"]
        lines += [f"  {sentence}" for sentence in draft]
    else:
        lines += ["  <In your own words: what the file is, and where it came from -- which",
                  "   program, game or download it belongs to.>"]
    lines += ["", "This report contains no file name, path, username or hostname."]
    out = _save(config, path, f"false-positive-{sample_sha[:12]}.txt", lines)
    if out is None:
        return None

    _warning(path, malware=False, found=found)
    print(f"\n[bold]ClamAV false positive report: {shown(current)}[/bold]")
    if changed_name:
        print(f"  [dim]Newer signatures name it {shown(current)} (it was {shown(threat)}).[/dim]")
    print_unwrapped(f"  Report: {shown(out)}")
    if cautions:
        print("  [bold yellow]Before you submit:[/bold yellow] Ensign's checks point the other way.")
        for caution in cautions:
            print_unwrapped(f"  [yellow]![/yellow] {shown(caution)}")
        print("    A report says you've checked the file is safe. If you're not sure, don't send it.")
    print_unwrapped(f"  The file is too large for ClamAV, so what you send is a sample: bytes "
                    f"{start:,} to {end:,} ({human_size(length)}). ClamAV flags it on its own, which "
                    f"is what its analysts need.")
    cut = f"tail -c +{start + 1} {shown(shell_quote(str(path)))} | head -c {length}"
    print("  To submit it with ClamAV's own tool, straight from the file (no copy is written):")
    print_unwrapped(f"    {cut} | clamsubmit -p - -V {shown(shell_quote(current))} -N 'Your name' "
                    f"-e 'you@example.com'")
    print("  ClamAV's web form needs a file. To make one:")
    print_unwrapped(f"    {cut} > ensign-sample.bin")
    print_unwrapped(f"  Then open {FORM_URL}, attach ensign-sample.bin, paste the report's details, "
                    f"and say in your own words why it's a false positive. Delete the sample once "
                    f"it's sent: until then, Ensign's scans flag it too (it's the part ClamAV flags).")
    return out


def _hint() -> str:
    from .commands import prefix
    return prefix()


def make_reports(scanner, config, paths: list[str], malware: bool = False) -> int:
    """--clamav-report for each path (--malware: the malware report).
    Returns how many reports were written."""
    make = make_malware_report if malware else make_report
    return sum(1 for p in paths if make(scanner, config, p) is not None)

"""Triage reports (`ensign-scan report triage PATH`): what flagged a file,
where in it, and what Ensign makes of it, saved to share when asking a
person or an AI for help understanding the detection.

Ensign never sends anything: it only prepares reports, and the person
decides what to share and where. The ClamAV reports (fpreport.py) are for
the person to submit to ClamAV, who need the file itself with them, so those
refuse personal files. A triage report holds no file, so personal files get
one too. What makes it safe to share is what it leaves out, the same two
layers as diagnostics.py:

  1. By construction: every field is taken from the triage result one by
     one, and only fields that can't identify you are kept. No path, file
     name or folder name (only what kind of place it's in: "your Downloads
     folder", "under /usr"); no username, hostname or real name; none of
     the file's own bytes (where a signature matched is given as offsets;
     the signature's own text is public and shown defanged, as triage
     shows it); personal information found in the file is counted by kind,
     never shown; a Steam game isn't named.
  2. As a safety net, before anything is written: the home path, username,
     hostname and real name are replaced wherever they still appear (an
     error message, say), credentials and email addresses are masked, and
     the result is checked again. If anything that identifies you or a
     credential is still found, nothing is written.

The report is saved as Markdown (for people) and JSON (for programs and AI
tools), both from the same data, readable only by you, in
<data_dir>/triage-reports/. File names come from the content's hash, never
from the file's name.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import triage as triage_mod
from .config import HOME

SCHEMA = "ensign.triage-report/1"
FOLDER = "triage-reports"

# Your home's usual folders: these names say nothing about you.
_HOME_FOLDERS = {"Downloads", "Documents", "Desktop", "Pictures", "Music", "Videos", "Templates",
                 "Public"}
_SYSTEM_TOPS = ("/usr", "/opt", "/etc", "/var", "/tmp", "/srv", "/boot", "/root", "/mnt", "/media")

CONTAINS = [
    "what kind of file it is (from its first bytes), its extension, size and SHA-256",
    "what kind of place it's in (such as \"your Downloads folder\"), never its name or folder",
    "the signature that flagged it, what kind it is, and where in the file it matched (offsets)",
    "how much of the file ClamAV checked, where it came from, and what Ensign makes of it",
    "how many of each kind of personal information Ensign found in it, never the information",
]
LEFT_OUT = [
    "the file itself, and any of its contents",
    "its name, its folder and its full path",
    "your username, real name, hostname and home folder's path",
    "the personal information found in it (only counted)",
    "which Steam game it belongs to",
    "the commands from a command history (only counted)",
]


class Unsafe(Exception):
    """The safety net still found something identifying: nothing is written."""


# ----------------------------------------------------------------------
# Layer 1: only what can't identify you
# ----------------------------------------------------------------------

def where(path: Path) -> str:
    """What kind of place `path` is in, without naming anything of yours."""
    parts = path.parts
    if "steamapps" in parts:
        return "a Steam library"
    try:
        inside = path.relative_to(HOME).parts
    except ValueError:
        inside = None
    if inside is not None and str(HOME) not in ("/", "/root"):
        if len(inside) <= 1:
            return "your home folder"
        top = inside[0]
        if top in _HOME_FOLDERS:
            return f"your {top} folder"
        if top == ".cache":
            return "a cache folder in your home"
        if top.startswith("."):
            return "a hidden folder in your home (settings or app data)"
        return "a folder in your home"
    if len(parts) > 2 and parts[1] == "home":
        return "another user's home folder"
    for top in _SYSTEM_TOPS:
        if path == Path(top) or Path(top) in path.parents:
            return f"under {top}"
    return "elsewhere on the system"


def _extension(path: Path) -> str | None:
    """The extension, when it's a plain one (letters and digits, short)."""
    ext = path.suffix[1:].lower()
    return ext if re.fullmatch(r"[a-z0-9]{1,8}", ext) else None


def _kind(path: Path) -> str:
    from . import filekind
    from .fsutil import open_for_scan
    try:
        fd, _st = open_for_scan(path)
    except OSError:
        return "unknown (it couldn't be read just now)"
    try:
        head = os.pread(fd, 16, 0)
    except OSError:   # opened, but a read failed (a disk error, say): as if it couldn't be opened
        return "unknown (it couldn't be read just now)"
    finally:
        os.close(fd)
    return {filekind.PROGRAM: "a program", filekind.SCRIPT: "a script",
            filekind.ZIP: "a zip archive (or a format built on one)"}.get(filekind.kind(head),
                                                                         "data (not a program)")


def _origin(o) -> dict:
    from . import steam
    if o.source == "steam":   # never the game's name
        summary = {steam.MATCH: "installed by Steam, exactly as Steam's record of the game's "
                                "current build lists it",
                   steam.DIFFERS: "a file of a Steam game, but with other contents than Steam's "
                                  "record of the current build",
                   steam.WORKSHOP: "part of a Steam Workshop item (community-made content)"
                   }.get(o.verdict, "a file in a Steam library")
        return {"source": "steam", "verdict": o.verdict, "summary": summary}
    return {"source": o.source, "verdict": o.verdict, "package": o.subject,
            "backend": o.backend, "summary": o.summary}


def _signature(sig) -> dict | None:
    if sig is None:
        return None
    parts = []
    for p in sig.parts:
        parts.append({
            "index": p.index, "kind": p.kind, "shown": p.shown, "position": p.position,
            "modifiers": p.modifiers, "searched": p.searched, "total": p.total,
            "capped": p.capped, "note": p.note,
            # where it matched; never the preview, which is the file's own bytes
            "matches": [{"offset": m.offset, "length": m.length} for m in p.matches],
        })
    return {"name": sig.name, "found": sig.found, "kind": sig.kind, "database": sig.database,
            "target": sig.target, "expression": sig.expression, "holds": sig.holds,
            "note": sig.note, "parts": parts}


def _without_path(value, path: Path):
    """value with the file's path, folder and name taken out of every piece
    of text in it: an error message, say, can quote them."""
    if isinstance(value, dict):
        return {k: _without_path(v, path) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_path(v, path) for v in value]
    if not isinstance(value, str):
        return value
    for text, said in ((str(path), "<the file>"), (str(path.parent), "<its folder>"),
                       (path.name, "<the file's name>")):
        if len(text) > 1:   # "/" and one-letter names would rewrite everything
            value = value.replace(text, said)
    return value


def build(res, version: str) -> dict:
    """The report's data, from a triage result, keeping only what can't
    identify you."""
    path = Path(res.path)
    det = res.detection
    personal = None
    if res.personal is not None:
        personal = {"whole_file_checked": res.personal.whole,
                    "found": [{"kind": f.kind, "label": f.label, "count": f.count}
                              for f in res.personal.found]}
    history = None
    if res.history:
        history = {"commands_matched": len(res.history.get("commands", []))}
    return _without_path({
        "schema": SCHEMA,
        "made_by": f"Ensign {version}",
        "made_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "sharing": {
            "about": "Made to be shared when asking a person or an AI for help understanding a "
                     "detection. It isn't a submission to ClamAV and contains no file.",
            "contains": CONTAINS,
            "left_out": LEFT_OUT,
        },
        "file": {
            "kind": _kind(path) if res.exists else "unknown (the file no longer exists)",
            "extension": _extension(path),
            "size": res.size,
            "sha256": res.sha256,
            "where": where(path),
            "exists": res.exists,
            "changed_since_scan": res.changed,
            "personal_by_what_it_is": res.nature,
        },
        "coverage": {"level": res.coverage.level, "detail": res.coverage.detail},
        "detection": None if det is None else {
            "signature": det.signature, "engine": det.engine, "allowed": det.allowed,
            "description": det.description, "note": det.note, "known_family": det.known_family,
            "also": [{"signature": o.signature, "engine": o.engine, "allowed": o.allowed,
                      "known_family": o.known_family} for o in det.also],
        },
        "signature": _signature(res.signature),
        "recheck": {"ran": res.recheck.ran, "status": res.recheck.status,
                    "signature": res.recheck.signature, "how": res.recheck.how},
        "origin": [_origin(o) for o in res.origin],
        # Reasons are made by Ensign from an error's name or strerror: no path or file text.
        "origin_not_checked": list(res.origin_unchecked),
        "sandbox": {"stopped_clamav_on": res.sandbox_stopped, "stopped_just_now": res.sandbox_stopped_now,
                    "scanned_since_without_a_stop": res.sandbox_scanned_since},
        "personal_information": personal,
        "personal_not_checked": res.personal_unchecked,
        "command_history": history,
        "command_history_not_shown": res.history_unread,
        "assessment": {"verdict": res.verdict,
                       "in_words": triage_mod._VERDICT_WORDS.get(res.verdict, res.verdict),
                       "reasons": list(res.reasons)},
    }, path)


# ----------------------------------------------------------------------
# Markdown, from the same data
# ----------------------------------------------------------------------

def markdown(data: dict) -> str:
    f, a = data["file"], data["assessment"]
    out = ["# Ensign triage report", "",
           "> **Before you share this:** it's made to be shared, for help understanding a "
           "detection. It doesn't hold the file, its name or folder, your username, hostname or "
           "home path, or the personal information found in it (only counted). It does hold the "
           "file's SHA-256: that can't be turned back into the file, but anyone who has the same "
           "file can recognise it. Read it first anyway: sharing is your call.", "",
           f"Made by {data['made_by']}, {data['made_at']}.", "",
           "## The file", "",
           f"- **Kind:** {f['kind']}" + (f", `.{f['extension']}`" if f["extension"] else ""),
           f"- **Size:** {f['size']:,} bytes" if f["size"] is not None else "- **Size:** unknown",
           f"- **SHA-256:** `{f['sha256'] or 'unknown'}`",
           f"- **Where:** {f['where']}"]
    if f["personal_by_what_it_is"]:
        out.append(f"- **Personal by what it is:** {f['personal_by_what_it_is']}")
    if not f["exists"]:
        out.append("- The file no longer exists: this comes from the last scan.")
    if f["changed_since_scan"]:
        out.append("- It has changed since it was scanned.")
    out += ["", "## What Ensign makes of it", "", f"**{a['in_words']}**", ""]
    out += [f"- {r}" for r in a["reasons"]]
    out += ["", "## Coverage", "", data["coverage"]["detail"]]
    det = data["detection"]
    out += ["", "## Detection", ""]
    if det is None:
        out.append("Nothing flagged it.")
    else:
        out.append(f"- **Signature:** `{det['signature']}` ({det['engine']})"
                   + (" — you allowed it" if det["allowed"] else ""))
        if det["known_family"]:
            out.append(f"- **Known malware family:** {det['known_family']}")
        if det["description"]:
            out.append(f"- **What the name means:** {det['description']}")
        if det["note"]:
            out.append(f"- **Note:** {det['note']}")
        for o in det["also"]:
            out.append(f"- **Also flagged by:** `{o['signature']}` ({o['engine']})"
                       + (" — you allowed it" if o["allowed"] else ""))
    sig = data["signature"]
    if sig:
        out += ["", "## Where it matched", ""]
        out.append(f"Signature `{sig['name']}`"
                   + (f", a {sig['kind']} signature" if sig["kind"] else "")
                   + (f" from `{sig['database']}`" if sig["database"] else "")
                   + (f", for {sig['target']}" if sig["target"] else "") + ".")
        if sig["expression"]:
            out.append(f"Logical expression: `{sig['expression']}`"
                       + ("" if sig["holds"] is None else
                          f" (holds on this file: {'yes' if sig['holds'] else 'no'})"))
        if sig["note"]:
            out.append(sig["note"])
        for p in sig["parts"]:
            label = f"Part {p['index']}" if p["index"] is not None else "Part"
            out += ["", f"**{label}** ({p['kind']}"
                    + (f", at {p['position']}" if p["position"] else "") + ")", "",
                    f"    {p['shown']}"]
            if p["matches"]:
                where_at = ", ".join(f"byte {m['offset']:,} ({m['length']} bytes)" for m in p["matches"])
                more = f" — {p['total']} in all" if p["total"] > len(p["matches"]) else ""
                out.append(f"\nMatched at {where_at}{more}.")
            elif p["searched"]:
                out.append("\nNot found in the file.")
            if p["note"]:
                out.append(f"\n{p['note']}")
    if data["origin"]:
        out += ["", "## Where it came from", ""]
        out += [f"- {o['summary']}" for o in data["origin"]]
    rc = data["recheck"]
    out += ["", "## Checked again just now", "",
            (f"Yes: {rc['how'] or 'scanned'}, {rc['status'] or 'no answer'}"
             + (f" ({rc['signature']})" if rc["signature"] else "")) if rc["ran"]
            else f"No{': ' + rc['how'] if rc['how'] else ''}. This comes from the last scan."]
    p = data["personal_information"]
    if p is not None:
        out += ["", "## Personal information in the file (counted, not shown)", ""]
        out += [f"- {x['label']}: {x['count']}" for x in p["found"]] or ["- None found."]
        if not p["whole_file_checked"]:
            out.append("- Not all of the file was checked for it.")
    elif data.get("personal_not_checked"):
        out += ["", "## Personal information in the file", "",
                f"- Not checked: {data['personal_not_checked']}."]
    if data["command_history"]:
        out += ["", f"The signature matched in {data['command_history']['commands_matched']} "
                    f"command(s) of a command history. They aren't shown."]
    out += ["", "---", "",
            "**Ensign never sends anything.** It prepared this report; whether to share it, and "
            "with whom, is up to you. To report a false positive to ClamAV, `ensign-scan report fp "
            "PATH` prepares that report, and `ensign-scan report malware PATH` one for a file ClamAV "
            "misses. You submit those yourself, and ClamAV needs the file itself with them, so "
            "Ensign won't prepare them for files with personal information.", ""]
    return "\n".join(out)


# ----------------------------------------------------------------------
# Layer 2: the safety net
# ----------------------------------------------------------------------

def scrub(text: str) -> str:
    """Replace what identifies you if it slipped in anyway, mask credentials
    and email addresses, then check again. Raises Unsafe if something is
    still found."""
    from . import personal
    from .diagnostics import _scrub
    text = _scrub(text)
    for kind, (_label, value) in personal._you().items():
        word = value.decode("utf-8", "surrogateescape")
        if kind == "home-path":
            text = text.replace(word, "/home/USER")
        else:   # personal's own word edges (so nothing it would find is missed), in any case
            text = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(word)}(?![A-Za-z0-9_])",
                          kind.upper().replace("-", "_"), text, flags=re.IGNORECASE)
    data = personal.masked(text.encode("utf-8", "surrogateescape"))
    left = [f.label for f in personal.check_text_here(data).found
            if f.kind in personal.CREDENTIALS or f.kind in personal.YOURS]
    if left:
        raise Unsafe(", ".join(left))
    return data.decode("utf-8", "surrogateescape")


def save(res, data_dir: str, version: str) -> tuple[Path, Path]:
    """Write the report as Markdown and JSON, readable only by you. Raises
    Unsafe (nothing written) or OSError."""
    data = build(res, version)
    md = scrub(markdown(data))
    js = scrub(json.dumps(data, indent=2, ensure_ascii=False))
    folder = Path(data_dir) / FOLDER
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{(res.sha256 or 'unknown')[:16]}-{stamp}"
    written = []
    for suffix, text in ((".md", md), (".json", js)):
        out = folder / (name + suffix)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text + ("" if text.endswith("\n") else "\n"))
        written.append(out)
    return written[0], written[1]


def run(scanner, config, paths: list[str], recheck: bool, version: str) -> int:
    """report triage for each path. Returns how many got no report."""
    from rich import print

    from .fsutil import print_unwrapped, shown
    failed = 0
    for p in paths:
        res = triage_mod.triage(scanner, p, recheck=recheck)
        if res is None:   # said on screen
            failed += 1
            continue
        try:
            md, js = save(res, config.data_dir, version)
        except Unsafe as exc:
            failed += 1
            print_unwrapped(f"[red]No report:[/red] {shown(p)}\n  Something that identifies you "
                            f"({shown(str(exc))}) was still in it after it was cleaned, so it "
                            f"wasn't written. Please report this as a bug (without the file). "
                            f"ensign-scan triage PATH shows the same answer on screen.")
            continue
        except OSError as exc:
            failed += 1
            print_unwrapped(f"[yellow]No report:[/yellow] {shown(p)}\n  It couldn't be saved: "
                            f"{shown(exc.strerror or exc)}.")
            continue
        words = triage_mod._VERDICT_WORDS.get(res.verdict, res.verdict)
        print_unwrapped(f"[bold]{shown(p)}[/bold]: {words}")
        print_unwrapped(f"  Saved, readable only by you:\n    {shown(md)}\n    {shown(js)}")
    if paths and failed < len(paths):
        print("\nMade to be shared, for help understanding a detection: no file name, folder, "
              "username or file contents. Ensign hasn't sent it anywhere and never will: sharing "
              "it is your call, so read it first. For a report to submit to ClamAV yourself: "
              "report fp or report malware.")
    return failed

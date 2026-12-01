"""ClamAV's whole-file hash signatures, for files too large for ClamAV.

ClamAV matches a hash signature (MD5 in .hdb, SHA-1 or SHA-256 in .hsb)
against a file it scans whole, so the sweep, which hands clamd slices,
never applies them. This module does it instead: it compares the file's
own hashes against ClamAV's.

Only entries that could match a file the sweep gets are kept. Each hash
signature names the exact file size it matches, or "*" for any size, and
ClamAV can't scan anything past 2 GiB, so almost none qualify: on the
official databases in November 2026, 13 of 542,031, all for any size (see
docs/Large_Files_Research.md). The check costs next to nothing, and lets
the sweep say truthfully that it covered them.

It follows ClamAV's own rules:

- a signature from an unsigned database is named NAME.UNOFFICIAL;
- names on ClamAV's ignore lists (.ign2, .ign) don't count;
- a file whose hash is on ClamAV's allowlists (.fp, .sfp) isn't flagged,
  whichever signature would match it;
- a signature asking for a newer engine than bigrules assumes is left out.

The signatures are read from ClamAV's databases in memory, and cached in
Ensign's data folder until freshclam changes them.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import bigrules

# ClamAV can't scan a file this large or larger, so only these are swept.
LARGE = 2**31

# Hex length -> hash algorithm, as ClamAV tells them apart.
_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}

CACHE_NAME = "clamav-hash-signatures.json"
_CACHE_VERSION = 1


@dataclass
class HashSigs:
    # algorithm -> hex hash -> [(name, size or None for any size)]
    signatures: dict[str, dict[str, list[tuple[str, int | None]]]] = field(default_factory=dict)
    # algorithm -> hex hash -> sizes (None: any size), from the allowlists
    allowed: dict[str, dict[str, list[int | None]]] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return sum(len(v) for by_hash in self.signatures.values() for v in by_hash.values())

    def algorithms(self) -> set[str]:
        """The hashes a file needs, to be checked against every signature."""
        return {algo for algo, by_hash in self.signatures.items() if by_hash}

    def match(self, hashes: dict[str, str], size: int) -> tuple[str, str] | None:
        """(signature name, algorithm) of the signature ClamAV would report
        first for a file with these hashes ({algorithm: hex}) and size, or None."""
        found = self.match_all(hashes, size)
        return found[0] if found else None

    def match_all(self, hashes: dict[str, str], size: int) -> list[tuple[str, str]]:
        """Every (signature name, algorithm) that matches a file with these
        hashes ({algorithm: hex}) and size, as clamscan --allmatch would
        report them: none if the file is on ClamAV's allowlists."""
        def fits(sizes) -> bool:
            return any(s is None or s == size for s in sizes)

        for algo, value in hashes.items():
            if fits(self.allowed.get(algo, {}).get(value.lower(), [])):
                return []
        found: list[tuple[str, str]] = []
        for algo in ("md5", "sha1", "sha256"):    # a fixed order, so the answer never varies
            value = hashes.get(algo)
            if value is None:
                continue
            for name, sig_size in self.signatures.get(algo, {}).get(value.lower(), []):
                if (sig_size is None or sig_size == size) and name not in (n for n, _ in found):
                    found.append((name, algo))
        return found


def _entry(line: str) -> tuple[str, str, int | None, str] | None:
    """(algorithm, hex, size or None, name) of one hash line that could
    match a file over LARGE, or None. Lines are HASH:SIZE:NAME[:FLEVEL]."""
    fields = line.strip().split(":")
    if len(fields) < 3:
        return None
    value, size_text, name = fields[0].strip().lower(), fields[1].strip(), fields[2].strip()
    algo = _ALGOS.get(len(value))
    if algo is None or not name or any(c not in "0123456789abcdef" for c in value):
        return None
    if len(fields) > 3 and fields[3].strip().isdigit() \
            and int(fields[3]) > bigrules.ASSUMED_ENGINE_FLEVEL:
        return None
    if size_text == "*":
        size = None
    elif size_text.isdigit() and int(size_text) >= LARGE:
        size = int(size_text)
    else:
        return None   # a size ClamAV scans itself, or a malformed one
    return algo, value, size, name


def read(db_dir: Path) -> HashSigs:
    """The hash signatures and allowlist entries that could apply to a file
    over LARGE, from ClamAV's databases in db_dir."""
    lines: list[tuple[str, str, bool]] = []    # (database name, line, signed)
    ignored: set[str] = set()

    def take(name: str, data: bytes, container: str | None) -> None:
        text = data.decode("latin-1")
        if name.endswith((".ign", ".ign2")):
            ignored.update(bigrules.ignore_list(name, text))
        else:
            lines.extend((name, ln, container is not None) for ln in text.splitlines() if ln.strip())

    bigrules.each_database(db_dir, (".hdb", ".hsb", ".fp", ".sfp", ".ign", ".ign2"), take)
    sigs = HashSigs()
    for database, line, signed in lines:
        entry = _entry(line)
        if entry is None:
            continue
        algo, value, size, name = entry
        if database.endswith((".fp", ".sfp")):
            sigs.allowed.setdefault(algo, {}).setdefault(value, []).append(size)
        elif name not in ignored:
            shown = name if signed else f"{name}.UNOFFICIAL"
            sigs.signatures.setdefault(algo, {}).setdefault(value, []).append((shown, size))
    return sigs


def load(data_dir: Path, db_dir: Path) -> HashSigs:
    """The signatures, from the cache while ClamAV's databases are the ones
    it was made from, else read again (and the cache rewritten). Raises
    OSError if the databases can't be read."""
    stamp = bigrules.fingerprint(db_dir)
    cache = bigrules.rules_dir(data_dir) / CACHE_NAME
    try:
        stored = json.loads(cache.read_text(encoding="utf-8"))
        if stored.get("version") == _CACHE_VERSION and stored.get("fingerprint") == stamp:
            return HashSigs(
                {a: {h: [(n, s) for n, s in v] for h, v in d.items()} for a, d in stored["signatures"].items()},
                stored["allowed"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass   # no cache yet, or not one this version can use: read the databases
    sigs = read(db_dir)
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_name(cache.name + ".tmp")
        tmp.write_text(json.dumps({"version": _CACHE_VERSION, "fingerprint": stamp,
                                   "signatures": sigs.signatures, "allowed": sigs.allowed}),
                       encoding="utf-8")
        os.replace(tmp, cache)
    except OSError:
        pass   # a cache that can't be written only costs a re-read next time
    return sigs

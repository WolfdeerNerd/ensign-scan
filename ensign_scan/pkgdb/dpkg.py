"""dpkg backend: Debian, Ubuntu and their derivatives (Mint, Pop!_OS, ...).

  owner:   dpkg-query -S <path>        which package lists this file
  verify:  dpkg --verify               every installed file vs. its MD5

Both are read-only. dpkg's integrity data is an MD5 per file
(/var/lib/dpkg/info/*.md5sums). MD5 is broken for deliberately crafted
collisions, so this catches accidental and careless changes, not an
attacker who builds a matching file on purpose. It is still the
distribution's own record, which is what this check compares against.
"""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from pathlib import Path

from . import verifyfmt
from .base import UNPARSED_KEPT, Backend, FileMismatch, VerifyResult, c_locale_env, tool, why_missing

_CFG_FILE = Path("/etc/dpkg/dpkg.cfg")
_CFG_DIR = Path("/etc/dpkg/dpkg.cfg.d")


def available() -> bool:
    return why_missing("dpkg", "dpkg-query") is None


def _parent_resolved(path: str) -> str:
    """The same file with its *directories* resolved, the file itself not.

    Debian and Ubuntu moved /bin, /lib, ... into /usr ("usrmerge"); /bin
    is now a symlink to /usr/bin, and dpkg records /usr/bin/ls, so it
    doesn't recognise /bin/ls. Resolving only the parent fixes that
    without following a symlinked *file* to its target, which would
    report the target's owner instead.
    """
    head, tail = os.path.split(path)
    return os.path.join(os.path.realpath(head or "/"), tail)


def _parse_search(stdout: str) -> dict[str, str]:
    """`dpkg-query -S` output -> {path: first owning package}.

    Lines look like "coreutils: /usr/bin/ls", "libc6:amd64: /usr/lib/...",
    or "pkg-a, pkg-b: /shared/path". Diversion lines ("diversion by X
    from: ...") are notes about a file, not owners, and are skipped.
    Package names can contain ":" (the architecture), so the split is on
    the first ": /", the start of the path.
    """
    owners: dict[str, str] = {}
    for line in stdout.splitlines():
        if line.startswith("diversion ") or ": /" not in line:
            continue
        packages, _, rest = line.partition(": /")
        first = packages.split(",")[0].strip()
        if first:
            owners.setdefault("/" + rest, first)
    return owners


def _search_with_answers(paths: list[str], timeout: float) -> tuple[dict[str, str], set[str]] | None:
    """dpkg-query -S for several paths at once: (owners, paths dpkg said
    nothing owns). None if the command couldn't run at all.

    dpkg-query treats its arguments as shell patterns, so a path containing
    "*" or "[" could match OTHER files, and a backslash is read as an
    escape: systemd's own "system-systemd\\x2dcryptsetup.slice" was asked
    about as "...x2dcryptsetup.slice" and came back "not owned". Every
    pattern character is escaped first, and only results whose path equals
    the one asked about are kept.

    "Nothing owns it" counts only when dpkg says so in its own words for
    that path. dpkg-query exits non-zero for that AND for real failures (a
    damaged database), and a failure must come out as "unknown".
    """
    patterns = {_glob_escape(p): p for p in paths}
    try:
        result = subprocess.run([tool("dpkg-query"), "-S", "--", *patterns], capture_output=True,
                                text=True, timeout=timeout, env=c_locale_env(), errors="surrogateescape")
    except (subprocess.TimeoutExpired, OSError):
        return None
    found = _parse_search(result.stdout)
    unowned = {p for pat, p in patterns.items() if f"no path found matching pattern {pat}" in result.stderr}
    return {p: found[p] for p in paths if p in found}, unowned


def _glob_escape(path: str) -> str:
    """A path as a dpkg-query pattern that matches only itself."""
    return re.sub(r"([\\*?\[\]])", r"\\\1", path)


def _search(paths: list[str], timeout: float) -> dict[str, str] | None:
    """Owners only (see _search_with_answers)."""
    answer = _search_with_answers(paths, timeout)
    return None if answer is None else answer[0]


def _version(package: str, timeout: float) -> str | None:
    try:
        result = subprocess.run([tool("dpkg-query"), "-W", "-f=${Version}", "--", package],
                                capture_output=True, text=True, timeout=timeout, env=c_locale_env(), errors="surrogateescape")
    except (subprocess.TimeoutExpired, OSError):
        return None
    return result.stdout.strip() if result.returncode == 0 and result.stdout.strip() else None


def owner(path: str, timeout: float = 10.0) -> tuple[str, str | None]:
    """Which installed package owns `path`. ("unknown", None) on any failure."""
    if not available():
        return ("unknown", None)
    candidates = list(dict.fromkeys([path, _parent_resolved(path)]))
    answer = _search_with_answers(candidates, timeout)
    if answer is None:
        return ("unknown", None)
    found, unowned = answer
    for candidate in candidates:
        if candidate in found:
            package = found[candidate]
            version = _version(package, timeout)
            return ("owned", f"{package} {version}" if version else package)
    if all(candidate in unowned for candidate in candidates):
        return ("unowned", None)
    # A pattern match for some other file (see _search_with_answers), or an
    # error dpkg reported in other words: either way, no real answer.
    return ("unknown", None)


def read_path_filters(cfg_file: Path = _CFG_FILE, cfg_dir: Path = _CFG_DIR) -> list[tuple[str, str]]:
    """dpkg's path-exclude / path-include settings, in the order dpkg reads them.

    dpkg reads the files in dpkg.cfg.d/ in name order, then dpkg.cfg. A
    setting may be written "path-exclude=/x/*" or "path-exclude /x/*".
    """
    try:
        files = sorted(p for p in cfg_dir.iterdir() if p.is_file()) if cfg_dir.is_dir() else []
    except OSError:  # unreadable: dpkg itself couldn't read it either, so nothing applies
        files = []
    files.append(cfg_file)
    filters: list[tuple[str, str]] = []
    for cfg in files:
        try:
            lines = cfg.read_text().splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.strip()
            for option in ("path-exclude", "path-include"):
                if line.startswith(option):
                    value = line[len(option):].lstrip(" =\t").strip()
                    if value:
                        filters.append((option, value))
    return filters


def is_excluded(path: str, filters: list[tuple[str, str]]) -> bool:
    """dpkg's rule: the LAST pattern that matches decides. Its patterns
    are fnmatch globs where "*" also matches "/", as in Python's fnmatch."""
    excluded = False
    for option, pattern in filters:
        if fnmatch.fnmatchcase(path, pattern):
            excluded = option == "path-exclude"
    return excluded


def parse_verify(output: str, owners: dict[str, str], filters: list[tuple[str, str]],
                 returncode: int = 0) -> VerifyResult:
    """Turn `dpkg --verify` output and its exit code into a VerifyResult
    (no commands run).

    Every line is either a verify line or unparsed: a "dpkg: warning:"
    line (such as a package whose file list is missing, which dpkg then
    treats as having no files) means a package wasn't really checked. The
    exit code is checked against dpkg(1): 0 when nothing differs, 1 when
    "a check or assertion command returned false" (something differs), 2
    for a fatal error. Anything else, or 1 with no difference printed,
    leaves a doubt."""
    mismatches: list[FileMismatch] = []
    candidates = parsed_lines = 0
    unparsed: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        candidates += 1
        parsed = verifyfmt.parse_line(line)
        if parsed is None:
            if len(unparsed) < UNPARSED_KEPT:
                unparsed.append(line.strip())
            continue
        parsed_lines += 1
        excluded = parsed.missing and is_excluded(parsed.path, filters)
        package = owners.get(parsed.path, "(unknown package)")
        for reason in parsed.reasons:
            mismatches.append(FileMismatch(
                package=package, filepath=parsed.path, reason=reason,
                is_config=parsed.is_config,
                unverified=(reason == verifyfmt.UNREADABLE),
                excluded=excluded,
            ))
    doubt = None
    if returncode not in (0, 1):
        doubt = f"dpkg --verify exited with code {returncode}"
    elif returncode == 1 and not parsed_lines:
        doubt = "dpkg --verify exited with code 1 (a check failed) but printed no difference"
    return VerifyResult(mismatches=mismatches, candidate_line_count=candidates,
                        parsed_line_count=parsed_lines, unparsed=tuple(unparsed), doubt=doubt)


def verify_all(timeout: float | None = None) -> VerifyResult | None:
    """`dpkg --verify`, with each finding's package looked up afterwards.
    No time limit unless one is passed (see pacman.verify_all)."""
    if not available():
        return None
    try:
        result = subprocess.run([tool("dpkg"), "--verify"], capture_output=True, text=True,
                                timeout=timeout, env=c_locale_env(), errors="surrogateescape")
    except subprocess.TimeoutExpired:
        return VerifyResult([], 0, error=f"dpkg --verify did not finish within {timeout:.0f}s. It "
                                         f"checks every file of every installed package.")
    except OSError as exc:
        return VerifyResult([], 0, error=f"dpkg --verify failed to run: {exc}")

    output = result.stdout + "\n" + result.stderr
    filters = read_path_filters()
    # Look up packages only for files that will be shown individually:
    # excluded files are summarised by count, and on a minimal install
    # there can be thousands of them.
    wanted = []
    for line in output.splitlines():
        parsed = verifyfmt.parse_line(line)
        if parsed and not (parsed.missing and is_excluded(parsed.path, filters)):
            wanted.append(parsed.path)
    owners: dict[str, str] = {}
    for start in range(0, len(wanted), 200):  # keep each command line a sane length
        owners.update(_search(wanted[start:start + 200], timeout=60.0) or {})
    return parse_verify(output, owners, filters, result.returncode)


def _owners_once(paths: list[str], timeout: float) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for start in range(0, len(paths), 200):
        chunk = paths[start:start + 200]
        answer = _search_with_answers(chunk, timeout)
        if answer is None:
            continue
        owned, unowned = answer
        for path in chunk:
            if path in owned:
                found[path] = owned[path].split(":")[0]  # "libc6:amd64" -> "libc6"
            elif path in unowned:
                found[path] = None
    return found


def owners(paths: list[str], timeout: float = 60.0) -> dict[str, str | None]:
    """dpkg-query -S for many paths, 200 per command: {path: package or None}.
    Paths dpkg gave no real answer for are left out ("unknown")."""
    if not available():
        return {}
    found = _owners_once(paths, timeout)
    # The reverse of _parent_resolved: on a merged-/usr system a package
    # built before the merge still records /lib/systemd/..., so a file found
    # at /usr/lib/systemd/... looks unowned. Ask once more under the old name.
    retry = {}
    for path, package in found.items():
        alias = _unmerged(path) if package is None else None
        if alias:
            retry[alias] = path
    if retry:
        for alias, package in _owners_once(list(retry), timeout).items():
            if package:
                found[retry[alias]] = package
    return found


_MERGED_DIRS = ("bin", "sbin", "lib", "lib32", "lib64", "libx32")


def _unmerged(path: str) -> str | None:
    """/usr/lib/x -> /lib/x when /lib is the merged-/usr symlink, else None."""
    parts = path.split("/", 3)  # ["", "usr", "lib", "x..."]
    if len(parts) == 4 and parts[1] == "usr" and parts[2] in _MERGED_DIRS:
        old = "/" + parts[2]
        if os.path.islink(old) and os.path.realpath(old) == "/usr/" + parts[2]:
            return f"{old}/{parts[3]}"
    return None


def verify_packages(packages: list[str], timeout: float | None = None) -> VerifyResult | None:
    """`dpkg --verify <package>...`: the same check, for these packages only."""
    if not available():
        return None
    if not packages:
        return VerifyResult([], 0)
    try:
        result = subprocess.run([tool("dpkg"), "--verify", "--", *packages], capture_output=True, text=True,
                                timeout=timeout, env=c_locale_env(), errors="surrogateescape")
    except subprocess.TimeoutExpired:
        return VerifyResult([], 0, error=f"dpkg --verify did not finish within {timeout:.0f}s")
    except OSError as exc:
        return VerifyResult([], 0, error=f"dpkg --verify failed to run: {exc}")
    if result.returncode != 0 and "is not installed" in result.stderr:
        return VerifyResult([], 0, error="dpkg --verify: a package to check is not installed")
    return parse_verify(result.stdout + "\n" + result.stderr, {}, read_path_filters(), result.returncode)


class DpkgBackend(Backend):
    """Debian, Ubuntu and derivatives."""
    name = "dpkg"
    label = "dpkg"
    verify_all_command = "sudo dpkg --verify"
    config_word = "config (conffile)"

    def available(self) -> bool:
        return available()

    def why_unavailable(self) -> str | None:
        return why_missing("dpkg", "dpkg-query")

    def owner(self, path: str) -> tuple[str, str | None]:
        return owner(path)

    def owners(self, paths: list[str]) -> dict[str, str | None]:
        return owners(paths)

    def verify_all(self) -> VerifyResult | None:
        return verify_all()

    def verify_packages(self, packages: list[str]) -> VerifyResult | None:
        return verify_packages(packages)

    def verify_command(self, package: str) -> str | None:
        return f"dpkg --verify {package}"

    def explain_reason(self, reason: str) -> str | None:
        from .. import explanations
        return explanations.explain_package_reason(reason)

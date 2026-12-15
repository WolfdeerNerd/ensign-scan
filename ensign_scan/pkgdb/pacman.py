"""Cross-reference pacman's own file-integrity check against Ensign's
tracked hashes -- entirely local, nothing leaves the machine.

`pacman -Qkk` verifies every installed file against the checksums,
sizes, and permissions pacman recorded when the package was installed.
A mismatch means "this file differs from what the package manager
thinks it installed" -- which is either a legitimate local edit (a
config file you changed on purpose) or something worth a closer look.
Ensign can't tell those apart on its own; this just surfaces pacman's
findings and, where Ensign has also scanned the same file, shows what
Ensign's last look at it found.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

from .base import UNPARSED_KEPT, Backend, c_locale_env, tool, why_missing

# Three line shapes are placed. "warning: pkg: /path (reason)" is a
# genuine mismatch, and "backup file: pkg: /path (reason)" one in pacman's
# own backup/config files -- expected to differ (that's what marking a file
# "backup" means: pacman won't complain about you editing it) and reported
# separately. And one "<pkg>: N total files, M altered files" summary per
# package, which is pacman's only sign that it checked that package: the
# 2012 patch that added -Qkk returns early for a package with no mtree
# file, after printing "<pkg>: no mtree file" and no summary (today's
# source not checked). Real -Qkk output was checked when this was written:
# backup-file lines, then the summary, exit 0. Every other line is kept
# as unparsed, never dropped.
#
# A path can contain spaces (cmake's docs ship "Borland Makefiles.rst"),
# so the path is everything up to the LAST bracketed reason on the line.
# pacman prints "<pkg>: <path> (<reason>)", and its reasons never contain
# brackets, while a path may: "/a (b)/c (Size mismatch)" still splits
# right, because the reason must be the bracket that ends the line.
_MISMATCH_RE = re.compile(
    r"^(?:(?P<kind>warning|backup file):\s*)?(?P<pkg>\S+):\s+(?P<path>/.*?)\s+\((?P<reason>[^()]+)\)\s*$"
)
# "<pkg>: 426 total files, 0 altered files". The singular ("1 total file")
# is accepted too, in case pacman prints it; not seen.
_SUMMARY_RE = re.compile(r"^(?P<pkg>\S+): \d+ total files?, \d+ altered files?$")


# Reasons that mean pacman could not READ the file, not that the file
# differs from the package. Seen in real `pacman -Qkk` output when it is
# run without root: root-only files can't be opened, so nothing was checked.
UNVERIFIED_REASONS = frozenset({
    "failed to calculate SHA256 checksum",
    "Permission denied",
})


@dataclass(frozen=True)
class PacmanMismatch:
    package: str
    filepath: str
    reason: str
    # True for pacman's own backup/config files (e.g. /etc/fstab) --
    # expected to be locally modified, not itself a sign of anything.
    is_backup: bool = False

    @property
    def unverified(self) -> bool:
        """pacman couldn't read this file, so it was never actually compared."""
        return self.reason in UNVERIFIED_REASONS

    # The same shape as base.FileMismatch, so one report serves every backend.
    @property
    def is_config(self) -> bool:
        return self.is_backup

    excluded = False  # pacman has no path-exclude equivalent


@dataclass(frozen=True)
class PacmanVerifyResult:
    mismatches: list[PacmanMismatch]
    # Every non-empty output line that isn't a package's summary line. A
    # gap between this and len(mismatches) means pacman printed something
    # the parser couldn't place (an error, "no mtree file", a new shape).
    candidate_line_count: int
    # Set if the command ran but didn't complete cleanly (timeout, a
    # permission problem, etc). Distinct from verify_all() returning
    # None, which means pacman itself isn't on PATH at all.
    error: str | None = None
    # The first few candidate lines that didn't parse, exactly as pacman
    # printed them, so the report can show what it couldn't read.
    unparsed: tuple[str, ...] = ()
    # The packages pacman printed a summary line for: the ones it checked.
    # Always a set for pacman's own output (see parse_qkk).
    summarized: frozenset[str] | None = None
    # pacman gives no exit-code reading Ensign relies on (see base.VerifyResult).
    doubt: str | None = None

def available() -> bool:
    return why_missing("pacman") is None


_OWNER_RE = re.compile(r"is owned by (\S+) (\S+)")


def owner(path: str, timeout: float = 10.0) -> tuple[str, str | None]:
    """Ask pacman which package owns a file (`pacman -Qo`). Read-only, local.

    Returns (state, package): ("owned", "name version"), ("unowned", None)
    when pacman says no package owns it, or ("unknown", None) when pacman
    is missing, timed out, or failed -- so an error is never reported as
    "not owned".
    """
    if not available():
        return ("unknown", None)
    try:
        result = subprocess.run([tool("pacman"), "-Qo", "--", path], capture_output=True,
                                text=True, timeout=timeout, env=c_locale_env(), errors="surrogateescape")
    except (subprocess.TimeoutExpired, OSError):
        return ("unknown", None)
    match = _OWNER_RE.search(result.stdout)
    if result.returncode == 0 and match:
        return ("owned", f"{match[1]} {match[2]}")
    if "No package owns" in result.stderr:
        return ("unowned", None)
    return ("unknown", None)


def verify_all(timeout: float | None = None) -> PacmanVerifyResult | None:
    """Run `pacman -Qkk` and parse mismatches. Read-only; changes nothing.

    No time limit by default: -Qkk hashes every file of every installed
    package, which on a big system can take a long time, and the user
    started it on purpose -- Ctrl+C stops it. A caller that needs a limit
    (a scheduled service, say) can pass one.

    Returns None ONLY if pacman isn't on PATH at all -- e.g. not an Arch
    system. If pacman exists but the command itself fails (a timeout, if
    one was given), the returned PacmanVerifyResult carries the real
    reason in `.error` instead of being silently indistinguishable from
    "not installed."
    """
    return _qkk([], timeout)


def verify_packages(packages: list[str], timeout: float | None = None) -> PacmanVerifyResult | None:
    """`pacman -Qkk <package>...`: the same check, for these packages only."""
    if not packages:
        return PacmanVerifyResult(mismatches=[], candidate_line_count=0, summarized=frozenset())
    return _qkk(["--", *packages], timeout)


def _qkk(extra: list[str], timeout: float | None) -> PacmanVerifyResult | None:
    if not available():
        return None
    try:
        result = subprocess.run(
            [tool("pacman"), "-Qkk", *extra], capture_output=True, text=True, timeout=timeout,
            env=c_locale_env(), errors="surrogateescape",
        )
    except subprocess.TimeoutExpired:
        return PacmanVerifyResult(
            mismatches=[], candidate_line_count=0,
            error=f"pacman -Qkk did not finish within {timeout:.0f}s. It checks "
                  f"every file of every installed package, which can be slow on "
                  f"systems with many packages.",
        )
    except OSError as exc:
        return PacmanVerifyResult(mismatches=[], candidate_line_count=0, error=f"pacman -Qkk failed to run: {exc}")
    if extra and result.returncode != 0 and "was not found" in result.stderr:
        # A package named here isn't installed (removed since the owner
        # lookup): pacman checks nothing at all, so nothing counts as verified.
        return PacmanVerifyResult(mismatches=[], candidate_line_count=0,
                                  error="pacman -Qkk: a package to check is not installed")
    return parse_qkk(result.stdout + "\n" + result.stderr)


def parse_qkk(output: str) -> PacmanVerifyResult:
    """Turn `pacman -Qkk` output into a PacmanVerifyResult (no commands run)."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    mismatches = []
    unparsed: list[str] = []
    summarized: set[str] = set()
    candidates = 0
    for line in lines:
        summary = _SUMMARY_RE.match(line)
        if summary:
            summarized.add(summary["pkg"])
            continue
        candidates += 1
        match = _MISMATCH_RE.match(line)
        if not match:
            if len(unparsed) < UNPARSED_KEPT:
                unparsed.append(line)
            continue
        mismatches.append(PacmanMismatch(
            package=match.group("pkg"),
            filepath=match.group("path"),
            reason=match.group("reason"),
            is_backup=(match.group("kind") == "backup file"),
        ))
    return PacmanVerifyResult(mismatches=mismatches, candidate_line_count=candidates,
                              unparsed=tuple(unparsed), summarized=frozenset(summarized))


# One line per owned path in `pacman -Qo` output: "<path> is owned by <name> <version>".
# The path may contain spaces, so it is everything before the LAST " is owned by ".
_OWNED_LINE_RE = re.compile(r"^(?P<path>/.*) is owned by (?P<name>\S+) \S+$")
_UNOWNED_LINE_RE = re.compile(r"^error: No package owns (?P<path>/.*)$")


def parse_owners(stdout: str, stderr: str, asked: list[str]) -> dict[str, str | None]:
    """`pacman -Qo` output for several paths -> {path: package name or None}.
    Only paths that were asked about, printed back exactly, are kept: if
    pacman ever prints a path differently, that path stays "unknown"."""
    wanted = set(asked)
    found: dict[str, str | None] = {}
    for line in stdout.splitlines():
        match = _OWNED_LINE_RE.match(line.strip())
        if match and match["path"] in wanted:
            found[match["path"]] = match["name"]
    for line in stderr.splitlines():
        match = _UNOWNED_LINE_RE.match(line.strip())
        if match and match["path"] in wanted and match["path"] not in found:
            found[match["path"]] = None
    return found


def parse_folder_owners(stdout: str, stderr: str, folders: list[str]) -> dict[str, str | None]:
    """`pacman -Qo` output for folders asked with a trailing slash ->
    {folder: a package that owns it, or None}. pacman prints a folder back
    with the slash ("/usr/bin/ is owned by bash 5.3-1"), one line per
    package that owns it; either form is matched, and only folders asked
    about are kept."""
    wanted = {f.rstrip("/") or "/": f for f in folders}
    found: dict[str, str | None] = {}
    for line in stdout.splitlines():
        match = _OWNED_LINE_RE.match(line.strip())
        key = match and (match["path"].rstrip("/") or "/")
        if key in wanted:
            found[wanted[key]] = match["name"]
    for line in stderr.splitlines():
        match = _UNOWNED_LINE_RE.match(line.strip())
        key = match and (match["path"].rstrip("/") or "/")
        if key in wanted and wanted[key] not in found:
            found[wanted[key]] = None
    return found


def folder_owners(folders: list[str], timeout: float = 60.0) -> dict[str, str | None]:
    """`pacman -Qo` for folders, 200 per command. pacman answers for a folder
    asked with a trailing slash (see parse_folder_owners)."""
    if not available():
        return {}
    found: dict[str, str | None] = {}
    for start in range(0, len(folders), 200):
        chunk = folders[start:start + 200]
        asked = [f.rstrip("/") + "/" for f in chunk]
        try:
            result = subprocess.run([tool("pacman"), "-Qo", "--", *asked], capture_output=True, text=True,
                                    timeout=timeout, env=c_locale_env(), errors="surrogateescape")
        except (subprocess.TimeoutExpired, OSError):
            continue
        found.update(parse_folder_owners(result.stdout, result.stderr, chunk))
    return found


def owners(paths: list[str], timeout: float = 60.0) -> dict[str, str | None]:
    """`pacman -Qo` for many paths, 200 per command (see parse_owners)."""
    if not available():
        return {}
    found: dict[str, str | None] = {}
    for start in range(0, len(paths), 200):
        chunk = paths[start:start + 200]
        try:
            result = subprocess.run([tool("pacman"), "-Qo", "--", *chunk], capture_output=True, text=True,
                                    timeout=timeout, env=c_locale_env(), errors="surrogateescape")
        except (subprocess.TimeoutExpired, OSError):
            continue
        found.update(parse_owners(result.stdout, result.stderr, chunk))
    return found


class PacmanBackend(Backend):
    """Arch Linux and derivatives (Manjaro, EndeavourOS, ...)."""
    name = "pacman"
    label = "pacman"
    verify_all_command = "sudo pacman -Qkk"
    config_word = "backup/config"

    def available(self) -> bool:
        return available()

    def why_unavailable(self) -> str | None:
        return why_missing("pacman")

    def owner(self, path: str) -> tuple[str, str | None]:
        return owner(path)

    def owners(self, paths: list[str]) -> dict[str, str | None]:
        return owners(paths)

    def folder_owners(self, folders: list[str]) -> dict[str, str | None]:
        return folder_owners(folders)

    def verify_all(self) -> PacmanVerifyResult | None:
        return verify_all()

    def verify_packages(self, packages: list[str]) -> PacmanVerifyResult | None:
        return verify_packages(packages)

    def verify_command(self, package: str) -> str | None:
        return f"pacman -Qkk {package}"

    def explain_reason(self, reason: str) -> str | None:
        from .. import explanations  # imported here: explanations is a sibling package module
        return explanations.explain_pacman_reason(reason)

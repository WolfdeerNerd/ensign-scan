"""The interface every package-manager backend implements.

Ensign asks a package manager two read-only questions:

  * owner(path)    -- which installed package owns this file, if any
  * verify_all()   -- which installed files no longer match their package

Each backend answers them with its own commands (pacman, dpkg, rpm).
Callers only ever talk to this interface, so nothing outside
ensign_scan/pkgdb needs to know which distribution it is running on.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..trust import clean_env, system_command


def c_locale_env() -> dict[str, str]:
    """The current environment with messages forced to English.

    Every backend parses its package manager's output by matching text
    ("is owned by", "No package owns", "missing"). Package managers
    translate those messages, so on a German or French system the parser
    would see words it doesn't know and quietly report "unknown" for
    everything. LC_ALL=C makes the output the same on every system.
    """
    return {**clean_env(), "LC_ALL": "C"}


def tool(name: str) -> str:
    """The package manager's command, by its absolute path in the system's
    folders, never your PATH (trust.system_command): what it says about a
    file is evidence. Raises OSError (FileNotFoundError) if there is none
    root alone could change; every backend already counts that as "unknown"."""
    found, why = system_command(name)
    if found is None:
        raise FileNotFoundError(why)
    return found


def why_missing(*names: str) -> str | None:
    """Why one of these commands can't be used, or None if all can."""
    for name in names:
        found, why = system_command(name)
        if found is None:
            return why
    return None


# How many unparsed lines a VerifyResult keeps, to show in the report.
UNPARSED_KEPT = 5


@dataclass(frozen=True)
class FileMismatch:
    """One way one installed file differs from its package's record.

    A file that differs in several ways (size and checksum, say) gives one
    FileMismatch per way, the same shape pacman's own output has.
    """
    package: str
    filepath: str
    # The difference in words ("Checksum mismatch", "File missing", ...).
    # explain_reason() looks these up for the report.
    reason: str
    # A file the package marks as configuration (pacman "backup", dpkg
    # conffile, rpm %config). Edited on purpose all the time, so reported
    # separately from real anomalies.
    is_config: bool = False
    # The package manager couldn't read the file, so it was never compared.
    unverified: bool = False
    # Left out on purpose by the system's own settings (dpkg path-exclude,
    # which minimal and container installs use to drop docs and man pages).
    excluded: bool = False


@dataclass(frozen=True)
class VerifyResult:
    mismatches: list[FileMismatch]
    # Every non-empty output line that isn't a per-package summary (which
    # only pacman prints). More of these than parsed lines means the
    # package manager printed something the parser couldn't place -- an
    # error, a warning, an unknown shape -- and the report says so instead
    # of dropping it.
    candidate_line_count: int
    # Set if the command ran but didn't finish cleanly (a timeout, say).
    # Distinct from verify_all() returning None: "can't run here at all".
    error: str | None = None
    # Output lines that parsed. One line can give several mismatches (a
    # file with a size AND a checksum change), so this, not
    # len(mismatches), is what to compare with candidate_line_count.
    parsed_line_count: int = 0
    # The first few candidate lines that didn't parse, as printed, so the
    # report can show what it couldn't read instead of silently dropping it.
    unparsed: tuple[str, ...] = ()
    # Why the package manager's silence can't be taken as "nothing
    # differs" even though every line was placed: an exit code that isn't
    # one its man page gives for a check that ran (dpkg, rpm). None if
    # there's no such reason.
    doubt: str | None = None
    # The packages the package manager confirmed it checked (pacman prints
    # "<pkg>: N total files, M altered files" for each). None for a
    # backend that prints no such confirmation (dpkg and rpm only print
    # differences), so there silence is all there is to go on.
    summarized: frozenset[str] | None = None


class Backend:
    # Short identifier, also the value accepted by `package_verification`.
    name: str = "base"
    # What users call this package manager in messages ("pacman package").
    label: str = "package"
    # The full-system check, as a user would run it by hand with root.
    # Shown when files couldn't be verified without root.
    verify_all_command: str | None = None
    # How the report names the package manager's config-file group.
    config_word: str = "config"

    def available(self) -> bool:
        """True if this backend's commands can actually run here."""
        raise NotImplementedError

    def why_unavailable(self) -> str | None:
        """Why available() is False, in a few words, or None."""
        return None

    def owner(self, path: str) -> tuple[str, str | None]:
        """("owned", "name version"), ("unowned", None), or ("unknown", None).

        "unknown" covers every failure (command missing, timed out,
        unexpected output), so an error is never reported as "not owned".
        """
        raise NotImplementedError

    def folder_owners(self, folders: list[str]) -> dict[str, str | None]:
        """{folder: a package that owns it, or None} for each folder the
        package manager answered for; others are left out ("unknown"). By
        default the same lookup as for files."""
        return self.owners(folders)

    def verify_all(self):
        """Check every installed file against the package database.
        Returns a VerifyResult (or a backend's compatible result), or None
        if this can't run here."""
        raise NotImplementedError

    def owners(self, paths: list[str]) -> dict[str, str | None]:
        """Owning package NAME for many paths at once: {path: name}, or
        {path: None} where the package manager says nothing owns it. A
        path left out of the result is "unknown" -- an error never counts
        as "not owned". Backends override this with one batched command;
        this fallback asks owner() once per path."""
        found: dict[str, str | None] = {}
        for path in paths:
            state, package = self.owner(path)
            if state == "owned" and package:
                found[path] = package.split()[0]
            elif state == "unowned":
                found[path] = None
        return found

    def verify_packages(self, packages: list[str]):
        """Like verify_all(), but only these packages' files. None if this
        backend can't do it, so callers treat everything as unverified."""
        return None

    def verify_command(self, package: str) -> str | None:
        """The command a user can run to check one package by hand, shown
        as a hint next to findings. None if there is no such command."""
        return None

    def explain_reason(self, reason: str) -> str | None:
        """A plain-words note for a mismatch reason, or None."""
        return None

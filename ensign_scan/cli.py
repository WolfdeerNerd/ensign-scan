"""Ensign command-line entry point (the `ensign-scan` command).

All side effects (greeting, logging setup, the scan itself) happen in
main(), not at import time, so the package can be imported by tests or
other scripts without launching a full system scan.
"""
from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    v = sys.version_info
    print(f"Ensign requires Python 3.11 or newer (found {v.major}.{v.minor}).")
    print("It uses the standard-library 'tomllib' module for config parsing.")
    raise SystemExit(1)

import argparse
import dataclasses
import logging
import os
import time
from pathlib import Path
from builtins import print as builtin_print
from importlib.metadata import PackageNotFoundError, version as dist_version

from rich import get_console, print

from ensign_scan.config import AS_ROOT, HOME, HOSTNAME, Config, ensure_default_config, legacy_notice
from ensign_scan import (
    allowlist, bigrules, commands, diagnostics, evidence, explanations, findings, fpreport, history, logo, logsetup,
    migrate, notify,
    owndb, persistence, pkgcheck, pkgdb, protect, sandbox, secrets, steamwatch, triage, trust,
)
from ensign_scan import clamd as clamd_mod
from ensign_scan.fsutil import is_gone, print_unwrapped, shown
from ensign_scan.runlock import AlreadyRunning, RunLock
from ensign_scan.reports import (
    error_summary,
    format_mismatch_report,
    incomplete_report,
    integrity_report,
    list_infected,
    package_report,
    scan_summary,
    suggest_fixes,
    unreadable_report,
    unsaved_report,
)
from ensign_scan.db import ReadOnlyRefused
from ensign_scan.scanner import ClamdUnsafe, Scanner

EXIT_BUSY = 75  # sysexits EX_TEMPFAIL: another Ensign holds the lock; try again later
EXIT_UNSAVED = 1  # the run finished, but some results couldn't be saved (see unsaved_report)
EXIT_INFECTED = 3  # the run finished and infected files are present (outranks EXIT_UNSAVED)
# --persistence: startup entries are new, changed or gone since you last
# acknowledged them. Entries it couldn't read (no root) don't count.
EXIT_PERSISTENCE_PENDING = 4
# The Steam watch lists something you haven't acknowledged (steamwatch.py):
# after a scan with nothing infected and nothing unsaved, or from `steam`.
EXIT_STEAM_PENDING = 5
EXIT_DORMANT_PENDING = 6   # files changed after a long rest, not yet acknowledged


def ensign_version() -> str:
    """The installed ensign-scan version, read from package metadata.

    pyproject.toml stays the single source of truth: installing the package
    records its version, and this reads it back. Running straight from a
    source checkout that was never installed has no metadata, so say so
    instead of guessing.
    """
    try:
        return dist_version("ensign-scan")
    except PackageNotFoundError:
        return "unknown (not installed; running from source)"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """The command line, in either form: a command (`ensign-scan allow PATH`,
    see commands.py) or the original options (`ensign-scan --allow PATH`),
    which keep working. Commands are rewritten into the options first, so
    everything below sees one form."""
    parser = argparse.ArgumentParser(
        prog=commands.PROG,
        usage=f"{commands.PROG} [COMMAND] [ARGS ...] [OPTIONS]\n"
              f"       {commands.PROG} [PATH ...] [OPTIONS]   (a scan)",
        description="Hash and ClamAV-scan the system.\n\n" + commands.overview(),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g_scan = parser.add_argument_group("options: scanning")
    g_results = parser.add_argument_group("options: results")
    g_decide = parser.add_argument_group("options: decisions (false positives, startup entries)")
    g_check = parser.add_argument_group("options: checks")
    g_setup = parser.add_argument_group("options: setup")
    parser.add_argument("--version", action="version",
                        version=f"ensign-scan {ensign_version()}")
    g_scan.add_argument("targets", nargs="*", metavar="PATH",
                        help="Directories to scan (default: scan_targets from config)")
    g_scan.add_argument("--config", metavar="PATH",
                        help="Config file (default: ~/.config/ensign-scan/config.toml)")
    g_scan.add_argument("--no-scan", action="store_true",
                        help="Hash and record files without ClamAV scanning")
    g_scan.add_argument("--skip-rescans", action="store_true",
                        help="Skip the passes after the scan that check infected files, files "
                             "marked as errors, and files not scanned for rescan_after_days again")
    g_scan.add_argument("--purge-missing", action="store_true",
                        help="Remove DB records for files that no longer exist, then exit")
    g_scan.add_argument("--rescan-errors", action="store_true",
                        help="Retry only files currently marked ERROR, then exit (no full scan)")
    g_check.add_argument("--verify-packages", "--verify-pacman", dest="verify_packages", action="store_true",
                        help="Check installed files against the package manager's records, then exit "
                             "(can be slow; --verify-pacman is the old name)")
    g_check.add_argument("--diagnostics", action="store_true",
                        help="Print versions, settings and counts for a bug report, then exit. "
                             "Contains no paths, usernames, hostnames or file names.")
    g_scan.add_argument("--clamscan-debug", action="store_true",
                        help="Read clamscan's debug log, and call a file not fully scanned where "
                             "ClamAV skipped part of it but still said OK: past one of the three "
                             "limits Ensign raises rather than lifts (regular-expression steps and "
                             "depth, HWP3 nesting), or on data it couldn't parse, unpack or read. "
                             "Slower: the log is large, and a file is found by scanning again in "
                             "halves. Applies to scans, rescans, the sweep, triage and report.")
    g_scan.add_argument("--allow-no-landlock", action="store_true",
                        help="On a kernel without Landlock (older than Linux 5.13, or with it "
                             "turned off), run clamscan with the rest of its sandbox: its system "
                             "calls stay limited and it can't gain privileges, but it can read and "
                             "write anything the user it runs as can. Without this, such a kernel "
                             "scans nothing. Where Landlock exists, it's used either way.")
    g_scan.add_argument("--sweep", action="store_true",
                        help="After this scan, sweep files too large for ClamAV (over ~2 GiB) in "
                             "slices. Only needed with sweep_huge_files = false: the sweep is on "
                             "by default")
    g_scan.add_argument("--update-rules", action="store_true",
                        help="Rebuild the YARA rules for files too large for ClamAV from ClamAV's "
                             "current signatures, check them, show what was translated and what "
                             "was skipped, then exit. Every sweep builds its own rules anyway; "
                             "this also accepts a drop in their number you know is real.")
    g_decide.add_argument("--allow", metavar="PATH", action="append", default=[],
                        help="Mark a file ClamAV flagged as a false positive (this exact content and "
                             "signature only), then exit. Asks to confirm. Can be given more than once.")
    g_decide.add_argument("--unallow", metavar="PATH", action="append", default=[],
                        help="Undo --allow for a file, then exit")
    g_decide.add_argument("--allow-folder", metavar="FOLDER",
                        help="Allow every file under FOLDER that one signature flags right now "
                             "(name it with --signature), then exit. Asks once to confirm. Files "
                             "that appear or change later are flagged again.")
    g_decide.add_argument("--unallow-folder", metavar="FOLDER",
                        help="Undo --allow-folder for FOLDER and --signature, then exit")
    g_decide.add_argument("--signature", metavar="NAME",
                        help="The signature name for --allow-folder / --unallow-folder, as shown "
                             "in the infected list; with --history, only that signature's events")
    g_results.add_argument("--list-allowed", action="store_true",
                        help="List the folders and files you've allowed, then exit")
    g_results.add_argument("--list-allowed-all", action="store_true",
                        help="Like --list-allowed, but also list the files inside each allowed folder")
    g_results.add_argument("--list-infected", action="store_true",
                        help="List the infected files from the last scans (all of them, or only "
                             "under the paths given), with their SHA-256, then exit. Doesn't scan")
    g_results.add_argument("--triage", metavar="PATH", action="append", default=[],
                        help="Everything Ensign knows about a file it has scanned: how much of it "
                             "was checked, what flagged it, where it came from, and what that "
                             "points to. Checks it again first (with clamscan) when clamd is running. Changes "
                             "nothing. Can be given more than once.")
    g_results.add_argument("--history", metavar="PATH", action="append", default=[],
                        help="What happened to a file that was ever flagged, newest first: when "
                             "it was flagged or allowed, changed, moved or copied, or its record "
                             "purged. Changes nothing. Can be given more than once.")
    g_results.add_argument("--history-all", action="store_true",
                        help="What happened across files (newest first), with counts per signature "
                             "and per file. Narrow it with --since, --until, --event and --signature")
    g_results.add_argument("--since", metavar="DATE",
                        help="With --history / --history-all: events on or after DATE (YYYY-MM-DD, UTC)")
    g_results.add_argument("--until", metavar="DATE",
                        help="With --history / --history-all: events up to and including DATE "
                             "(YYYY-MM-DD, UTC)")
    g_results.add_argument("--event", metavar="KIND",
                        help="With --history / --history-all: only events of this kind (status, "
                             "flagged-changed, moved, copied, gone, dormant-changed, steam, package-modified, "
                             "package-restored, package-unowned-new)")
    g_results.add_argument("--json", action="store_true",
                        help="With --triage or --history: print the results as JSON (for scripts and AI "
                             "agents) instead of text. Everything else Ensign prints goes to "
                             "stderr.")
    g_results.add_argument("--malware", action="store_true",
                        help="With --clamav-report: prepare a malware report instead, for a file "
                             "ClamAV calls clean that you believe is malware (ClamAV's malware "
                             "form is for what it misses).")
    g_results.add_argument("--triage-report", metavar="PATH", action="append", default=[],
                        help="Save a triage report about a file: what flagged it, where in it, and "
                             "what Ensign makes of it, as Markdown and JSON, to share when asking "
                             "for help. It holds no file name, folder, username or file contents. "
                             "Not a submission to ClamAV. Can be given more than once.")
    g_results.add_argument("--clamav-report", metavar="PATH", action="append", default=[],
                        help="Prepare a false-positive report for ClamAV about a file it flagged, "
                             "then exit. Checks the file again first. Nothing is sent: you submit "
                             "it. Can be given more than once.")
    g_decide.add_argument("--persistence", action="store_true",
                        help="Check the places programs use to start themselves (systemd units, "
                             "shell startup files, autostart, cron, ld.so.preload, pacman hooks) "
                             "for entries that are new, changed or gone since you acknowledged "
                             "them, then exit. Changes nothing.")
    g_decide.add_argument("--acknowledge", metavar="PATH", action="append", default=[],
                        help="Accept one startup entry the persistence check lists, as it is now, "
                             "then exit. Asks to confirm. Can be given more than once.")
    g_decide.add_argument("--acknowledge-all", action="store_true",
                        help="Show the persistence check, then accept everything it lists. Asks "
                             "to confirm.")
    g_decide.add_argument("--steam", action="store_true",
                        help="List what the Steam watch found (Workshop items carrying programs or "
                             "scripts, game updates worth a look, renamed games), then exit. Reads "
                             "Steam's files and changes nothing of Steam's; updates the watch's own "
                             "records in Ensign's database.")
    g_decide.add_argument("--acknowledge-steam", metavar="ID", action="append", default=[],
                        help="Mark one Steam watch finding as looked at, by the ID it's listed with, "
                             "then exit. Asks to confirm. Can be given more than once.")
    g_decide.add_argument("--acknowledge-steam-all", action="store_true",
                        help="Show the Steam watch, then mark everything it lists as looked at. "
                             "Asks to confirm.")
    g_decide.add_argument("--acknowledge-changed", metavar="PATH", action="append", default=[],
                        help="Mark a file listed as changed after a long rest (dormant_after_days) "
                             "as looked at, then exit. Asks to confirm. Can be given more than once.")
    g_decide.add_argument("--acknowledge-changed-all", action="store_true",
                        help="Show the files listed as changed after a long rest, then mark them all "
                             "as looked at. Asks to confirm.")
    g_results.add_argument("--read-only", action="store_true",
                        help="Promise this run changes nothing: refuse any command that would "
                             "write, open the database so it can't be changed, and skip the logs "
                             "and the starter config. For triage, the lists, persistence, "
                             "verify-packages, suggest-fixes and diagnostics. Meant for AI agents "
                             "and scripts.")
    g_decide.add_argument("--yes", action="store_true",
                        help="Don't ask to confirm --allow, --allow-folder, --acknowledge, "
                             "--acknowledge-all, --acknowledge-steam, --acknowledge-steam-all, "
                             "--protect or --unprotect (for scripts)")
    g_setup.add_argument("--protect", action="store_true",
                        help="With sudo: keep your config and your decisions (allowances, "
                             "acknowledged startup entries and Steam findings) where only root "
                             "can change them, so "
                             "nothing running as you can. Shows your config and asks first, then exit")
    g_setup.add_argument("--protected", action="store_true",
                        help="With sudo, before --allow, --unallow, --allow-folder, --unallow-folder, "
                             "--persistence, --acknowledge, --acknowledge-all or --acknowledge-steam "
                             "ID: change your protected decisions (see --protect) instead of root's "
                             "own")
    g_setup.add_argument("--uninstall", action="store_true",
                        help="Delete everything Ensign made (with sudo: root's files too), after "
                             "listing it and asking you to type 'uninstall'. Offers to save your "
                             "decisions first, then says how to remove the program itself")
    g_setup.add_argument("--unprotect", action="store_true",
                        help="With sudo: undo --protect, so your runs use your own config and "
                             "database again. Asks first, then exit")
    g_check.add_argument("--suggest-fixes", action="store_true",
                        help="List files Ensign or ClamAV could not read, grouped by directory, then exit (no full scan). "
                             "Scoped to any targets given.")
    argv = list(sys.argv[1:] if argv is None else argv)
    takes_value = {opt for action in parser._actions if action.option_strings and action.nargs != 0
                   for opt in action.option_strings}
    try:
        argv = commands.translate(argv, takes_value)
    except commands.UsageError as exc:
        commands.fail(exc)
    args = parser.parse_args(argv)
    if args.signature and not (args.allow_folder or args.unallow_folder or args.history or args.history_all):
        parser.error("--signature goes with --allow-folder, --unallow-folder or history")
    if args.unallow_folder and not args.signature:
        parser.error("--unallow-folder needs --signature NAME")
    if args.allow_folder and args.unallow_folder:
        parser.error("--allow-folder and --unallow-folder can't be used together")
    if args.protect and args.unprotect:
        parser.error("--protect and --unprotect can't be used together")
    if args.protected and not (args.allow or args.unallow or args.allow_folder or args.unallow_folder
                               or args.persistence or args.acknowledge or args.acknowledge_all
                               or args.acknowledge_steam):
        parser.error("--protected goes with --allow, --unallow, --allow-folder, --unallow-folder, "
                     "--persistence, --acknowledge, --acknowledge-all or --acknowledge-steam. To see "
                     "what's allowed, run ensign-scan list allowed as yourself.")
    return args


def setup_logging(config: Config) -> None:
    logsetup.setup(config)


def _task(args) -> str:
    """What this run is about to do, for the greeting."""
    if args.clamav_report or args.triage_report:
        return "be drafting your report" + ("s" if len(args.clamav_report + args.triage_report) > 1 else "")
    if args.triage:
        return "be looking into your file" + ("s" if len(args.triage) > 1 else "")
    if args.history or args.history_all:
        return "be looking back through your history"
    if args.list_infected or args.list_allowed or args.list_allowed_all:
        return "be gathering your list"
    if (args.allow or args.unallow or args.allow_folder or args.unallow_folder
            or args.acknowledge_changed or args.acknowledge_changed_all):
        return "be recording your decision"
    if args.persistence or args.acknowledge or args.acknowledge_all:
        return "be checking your startup entries"
    if args.steam or args.acknowledge_steam or args.acknowledge_steam_all:
        return "be checking your Steam libraries"
    if args.update_rules:
        return "be rebuilding the sweep's rules"
    if args.purge_missing:
        return "be tidying up the database"
    if args.rescan_errors:
        return "be retrying the files that couldn't be scanned"
    if args.verify_packages:
        return "be checking your packages"
    if args.suggest_fixes:
        return "be looking for fixes"
    return "start scanning your system"


def greet(config: Config, task: str = "start scanning your system") -> None:
    print()
    lines = logo.banner(get_console())   # None in a pipe, a narrow window, or without UTF-8
    if lines:
        # Two more blank lines above the logo, to round out its padding with
        # the gaps beside and below it.
        print()
        print()
        for line in lines:
            print(line)
        print()
    print(f" Greetings, {HOME.name}!")
    print("-" * logo.RULE_WIDTH)
    print(f" I, Ensign, will {task} shortly…")
    print(f" Host:     {HOSTNAME}")
    print(f" Config:   {shown(config.source)}")
    print(f" Database: {shown(config.data_dir / 'system.db')}")
    print("-" * logo.RULE_WIDTH)


# Every run ends with a blank line before the shell prompt, as the scan's
# footer does. The footer prints its own; _end_gap() adds it for the rest.
_ended_with_gap = False


def _end_gap() -> None:
    if not _ended_with_gap:
        print()


def _sandbox_notice(allow_no_landlock: bool) -> None:
    """Say up front when clamscan's sandbox can't be fully applied here, so a
    run of "not scanned" errors doesn't come as a surprise."""
    if not clamd_mod.SANDBOX:
        return
    if sandbox.machine() is None:
        print("[yellow]clamscan's sandbox has no list of allowed system calls for this CPU yet, so "
              "nothing will be scanned: files are recorded as not scanned.[/yellow]")
        return
    if sandbox.landlock_abi() >= 1:
        return
    if allow_no_landlock:
        print("[yellow]--allow-no-landlock: this kernel has no Landlock, so clamscan runs with only "
              "part of its sandbox. Its system calls are still limited and it can't gain "
              "privileges, but it can read and write anything the user it runs as can.[/yellow]")
    else:
        print("[yellow]This kernel has no Landlock (it needs Linux 5.13 or newer, with Landlock "
              "turned on), so clamscan's sandbox can't be applied and nothing will be scanned: "
              "files are recorded as not scanned. To scan with the rest of the sandbox, run again "
              "with --allow-no-landlock.[/yellow]")


def _upgrade_protected(args, as_root: bool) -> None:
    """A protected user's runs stop on a decisions file made by an older
    Ensign (they can't change it): any sudo run brings it up to date. Not a
    --read-only one: that run promises to change nothing, and the upgrade
    writes to every protected user's decisions file."""
    if not as_root or args.read_only:
        return
    upgraded = protect.upgrade_all()
    if upgraded:
        print(f"[ensign] Upgraded the protected decisions of {len(upgraded)} "
              f"user{'s' if len(upgraded) != 1 else ''} for this version of Ensign.")


def main() -> int:
    stdout = sys.stdout
    try:
        return _main()
    finally:
        _end_gap()
        sys.stdout = stdout   # --json pointed it at stderr


def _main() -> int:
    global _ended_with_gap
    # Everything Ensign creates (data folder, database and its -wal/-shm
    # files, logs, config, reports) is readable by its owner only: the
    # database maps every file on the machine, including where secrets
    # live. Only new files are affected; existing ones keep the permissions
    # they have, so a folder you opened up on purpose stays that way.
    os.umask(0o077)
    args = parse_args()
    # Absolute, normalized paths: the database, the excludes and the scoped
    # reports all work on absolute paths, so "cd ~ && ensign-scan Downloads"
    # must mean /home/you/Downloads -- not "Downloads", which would be
    # stored relative to wherever you stood and would slip past every exclude.
    args.targets = [os.path.abspath(t) for t in args.targets]
    args.allow = [os.path.abspath(p) for p in args.allow]
    args.unallow = [os.path.abspath(p) for p in args.unallow]
    args.clamav_report = [os.path.abspath(p) for p in args.clamav_report]
    args.triage_report = [os.path.abspath(p) for p in args.triage_report]
    args.triage = [os.path.abspath(p) for p in args.triage]
    args.history = [os.path.abspath(p) for p in args.history]
    args.acknowledge_changed = [os.path.abspath(p) for p in args.acknowledge_changed]
    refused = _read_only_refusal(args) if args.read_only else None
    if refused:
        print(f"[red]--read-only:[/red] {shown(refused)}")
        print("  Nothing was changed.")
        return 2
    if args.malware and not args.clamav_report:
        print("[red]--malware goes with a ClamAV report: ensign-scan report malware PATH[/red]")
        return 2
    if args.json and not (args.triage or args.history or args.history_all):
        print("[red]--json works with --triage and --history (ensign-scan triage PATH --json, "
              "ensign-scan history --json) only, for now.[/red]")
        return 2
    if (args.since or args.until or args.event) and not (args.history or args.history_all):
        print("[red]--since, --until and --event go with history (ensign-scan history ...).[/red]")
        return 2
    # JSON goes to the real stdout, and only JSON: anything else this run
    # prints (notices, the greeting) goes to stderr, so a script or an
    # agent reading the output can always parse it. main() restores stdout.
    args.json_out = None
    if args.json:
        args.json_out = sys.stdout
        sys.stdout = sys.stderr
    # The audit stores entries with their folders resolved (/lib/x is
    # /usr/lib/x on a merged-/usr system); the file itself is not followed.
    args.acknowledge = [persistence.resolve_dirs(os.path.abspath(p)) for p in args.acknowledge]
    args.allow_folder = os.path.abspath(args.allow_folder) if args.allow_folder else None
    args.unallow_folder = os.path.abspath(args.unallow_folder) if args.unallow_folder else None
    # Hints Ensign prints carry this run's --config, so pasting one acts on
    # the same config and database.
    commands.remember_config(os.path.abspath(args.config) if args.config else None)
    # Before anything that writes (starter config, logs, database) or prints
    # personal details (the greeting): diagnostics must be read-only and clean.
    if args.diagnostics:
        builtin_print(diagnostics.report(args.config))
        return 0
    if args.protect or args.unprotect:
        return _run_protect(args)
    if args.uninstall:
        # Before anything reads the config or the database: an uninstall
        # has to work when they're broken, too.
        from ensign_scan import uninstall
        # A config named with --config or $ENSIGN_CONFIG can move the data
        # elsewhere (data_dir); that data is Ensign's too. Under sudo the
        # config is root's, already in root_plan.
        return uninstall.run(config=None if AS_ROOT else (args.config or os.environ.get("ENSIGN_CONFIG")))
    clamd_mod.LANDLOCK_OPTIONAL = args.allow_no_landlock
    _sandbox_notice(args.allow_no_landlock)
    _upgrade_protected(args, AS_ROOT)
    if args.protected and not AS_ROOT:
        print("[bold red]✗[/bold red] --protected changes your protected decisions, which only root "
              f"can write. Run it with sudo: sudo ensign-scan --protected ...{shown(trust.sudo_note())}")
        return 1
    # Protected mode (protect.py): before anything reads your own config.
    protected = None
    if not AS_ROOT:
        try:
            protected = protect.status()
        except protect.Unsafe as exc:
            print(f"[bold red]✗ Protected mode:[/bold red] {shown(str(exc))}")
            print("Nothing was scanned. Your own config isn't used instead: in protected mode it never is.")
            return 1
        if protected:
            refusal = _protected_refusal(args)
            if refusal:
                print(f"[bold red]✗[/bold red] {shown(refusal)}")
                return 1
            allowlist.show_protected_commands()
            persistence.show_protected_commands()
            steamwatch.show_protected_commands()
    # Before the starter config: it must never be written next to an old
    # config that's about to move into the new place.
    # --read-only: nothing is moved or created; a run that would need either
    # reads whatever is already there (and refuses if there's no database).
    moved, not_moved = ([], []) if args.read_only else migrate.move_legacy_folders(args.config)
    if moved:
        print("[green]Moved Ensign's folders to their new names (ensign-scan, since 0.8.1):[/green]")
        for line in moved:
            print(shown(line))
        print("If a script or timer names an old path, update it.")
    try:
        if protected:
            config = dataclasses.replace(Config.load(protected.config), decisions_db=protected.decisions)
        else:
            if not args.config and not args.read_only:
                ensure_default_config()
            config = Config.load(args.config)
    except ValueError as exc:   # a malformed config, TOML syntax errors included
        print(f"[bold red]✗ Config error:[/bold red] {shown(str(exc))}")
        print("Nothing was scanned. Fix the setting named above and run again.")
        return 1
    if protected:
        print(f"[ensign] Protected: your config and decisions are root's copies. Change the "
              f"config with: sudoedit {shown(str(protected.config))}")
    # Still on the pre-0.8.1 folders: say so before the run and again after
    # it, where it isn't scrolled away under the scan.
    notice = legacy_notice(config, not_moved)
    if notice:
        _print_legacy(notice)
    try:
        return _after_config(args, config)
    finally:
        if notice:
            _print_legacy(notice)
            _ended_with_gap = False


def _protected_refusal(args) -> str | None:
    """Why this run can't go ahead in protected mode, or None."""
    if args.config or os.environ.get("ENSIGN_CONFIG"):
        return ("You are protected, so your runs only use root's copy of your config: "
                "--config and $ENSIGN_CONFIG aren't used. If you didn't set ENSIGN_CONFIG "
                "yourself, find out what did (your shell's startup files, for a start).")
    if (args.allow or args.unallow or args.allow_folder or args.unallow_folder
            or args.acknowledge or args.acknowledge_all or args.acknowledge_steam or args.acknowledge_steam_all):
        return ("You are protected, so your allowances and acknowledgments (startup entries, the "
                "Steam watch) are root's, and your user can't change them. Change them with sudo and --protected, "
                "for example: sudo ensign-scan --protected allow PATH." + trust.sudo_note() + " Nothing was changed.")
    return None


def _protected_writer(scanner: Scanner):
    """For sudo ... --protected: (engine on the user's protected decisions,
    with root's own records as the evidence; the log for acknowledgments),
    or None with the reason printed."""
    from ensign_scan.db import make_protected_writer
    try:
        uid = protect.target_uid()
    except protect.CantProtect as exc:
        print(f"[bold red]✗ {shown(str(exc))}[/bold red]")
        return None
    path = protect.decisions_path(uid)
    if not protect.is_protected(uid) or not path.is_file():
        print("[bold red]✗ You aren't protected,[/bold red] so there are no protected decisions to "
              "change. Without --protected, sudo changes root's own; as yourself, your own. "
              "To protect yours: sudo ensign-scan protect")
        return None
    why = protect.trust.untrusted_reason(path)
    if why:
        print(f"[bold red]✗ Your protected decisions file isn't safe to use:[/bold red] {shown(why)}")
        return None
    # Upgraded at the start of this run (protect.upgrade_all); if that
    # failed, writing to it would fail halfway with "no such column".
    import sqlite3
    try:
        owndb.register(path)
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            missing = protect.missing_columns(conn)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        print(f"[bold red]✗ Your protected decisions file can't be read:[/bold red] {shown(str(exc))}")
        return None
    if missing:
        print("[bold red]✗ Your protected decisions file is from an older Ensign and couldn't be "
              "upgraded.[/bold red] The reason is in Ensign's log. Nothing was changed.")
        return None
    allowlist.use_protected_decisions()
    persistence.show_protected_commands()
    print(f"[ensign] Changing your protected decisions ({shown(str(path))}). The evidence that a "
          f"file was flagged is root's own scan.")
    return (make_protected_writer(path, scanner.engine.url.database),
            protect.data_dir(uid) / "persistence_acknowledged.log")


def _run_protect(args) -> int:
    """sudo ensign-scan --protect / --unprotect (protect.py)."""
    from ensign_scan.config import EXAMPLE_CONFIG, _user_config_to_copy
    try:
        uid = protect.target_uid()
        if args.unprotect:
            if protect.unprotect(uid, _confirm(args.yes)):
                print("[green]✓ Unprotected.[/green] Your next run uses your own config and database.")
            return 0
        copied_from, text = _user_config_to_copy()
        found = protect.protect(uid, text if copied_from else EXAMPLE_CONFIG, copied_from,
                                _confirm(args.yes))
    except protect.CantProtect as exc:
        print(f"[bold red]✗ {shown(str(exc))}[/bold red]")
        return 1
    if found:
        print("[green]✓ Protected.[/green] Your own runs now use:")
        print(f"  config:    {shown(str(found.config))}")
        print(f"  decisions: {shown(str(found.decisions))} (empty)")
        print(f"Change the config with: sudoedit {shown(str(found.config))}")
        print("Your own ~/.config/ensign-scan/config.toml isn't read any more. "
              "Undo all this with: sudo ensign-scan unprotect")
        print("Allow files and acknowledge startup entries with sudo and --protected, for example: "
              "sudo ensign-scan --protected allow PATH. Your runs show what needs it, as before.")
    return 0


def _print_legacy(notice: str) -> None:
    # Line by line: shown() writes a newline out as "\\n".
    for line in notice.splitlines():
        print(f"[yellow]{shown(line)}[/yellow]")


def _after_config(args, config: Config) -> int:
    secrets.load_custom(config)
    explanations.load_custom(config)
    pkgdb.configure(config.package_verification)
    if not args.read_only:
        # Not with --read-only: it makes the logs folder and prunes old logs.
        # Errors then go to stderr instead.
        setup_logging(config)

    # The read-only reports never write to the database, so they don't need
    # the lock and can run alongside a scan. run() handles --purge-missing
    # and --rescan-errors first, so with either one also given, the run
    # writes and must take the lock like any other.
    writes = (args.purge_missing or args.rescan_errors or args.allow or args.unallow
              or args.allow_folder or args.unallow_folder or args.acknowledge or args.acknowledge_all
              or args.acknowledge_steam or args.acknowledge_steam_all or args.steam
              or args.acknowledge_changed or args.acknowledge_changed_all
              or args.update_rules)
    readonly = (args.verify_packages or args.suggest_fixes or args.list_allowed or args.list_allowed_all
                or args.list_infected
                or args.triage
                or args.history or args.history_all
                or args.clamav_report
                or args.triage_report
                or args.persistence)
    if readonly and not writes:
        return run(args, config)

    lock = RunLock(config.data_dir / "ensign.lock")
    try:
        lock.acquire()
    except AlreadyRunning as busy:
        who = f"pid {busy.holder_pid}" if busy.holder_pid else "another process"
        if busy.looks_like_ensign is False:
            # Anything running as you can take the lock and keep every run,
            # scheduled ones included, from starting. Say so.
            print(f"[bold red]! The run lock is held by {who}, which doesn't look like Ensign:"
                  f"[/bold red] {shown(busy.holder_cmd)}")
            print("  Something may be keeping Ensign from running. Check that process. Not "
                  "starting.")
        else:
            print(f"[yellow]Ensign is already running ({who}). Not starting a second one.[/yellow]")
            if busy.holder_cmd:
                print(f"  Its command: {shown(busy.holder_cmd)}")
        if busy.written_pid is not None and busy.holder_pid is not None \
                and busy.written_pid != busy.holder_pid:
            print(f"  [yellow]The lock file says pid {busy.written_pid}, but the system says "
                  f"{busy.holder_pid} holds it.[/yellow]")
        print(f"  Lock: {shown(busy.path)}")
        return EXIT_BUSY
    except OSError as exc:   # e.g. ELOOP: the lock file is a symlink (runlock.py)
        print(f"[bold red]✗ Couldn't take the run lock:[/bold red] {shown(lock.path)}: "
              f"{shown(exc.strerror or str(exc))}")
        print("  If it's a symlink, something other than Ensign put it there. Nothing was scanned.")
        return 1
    try:
        return run(args, config)
    finally:
        lock.release()


# What --read-only allows: commands that only read. Anything else is
# refused before Ensign touches anything (see _read_only_refusal).
READ_ONLY_COMMANDS = ("triage", "history", "list infected", "list allowed", "persistence", "verify-packages",
                      "suggest-fixes", "diagnostics")


def _read_only_refusal(args) -> str | None:
    """Why this --read-only run can't go ahead, or None. Checked first,
    before any config, folder, log or database is touched."""
    writes = {
        "scan (the default with no command)": not any((
            args.triage, args.history, args.history_all, args.list_infected, args.list_allowed, args.list_allowed_all, args.persistence,
            args.verify_packages, args.suggest_fixes, args.diagnostics, args.clamav_report,
            args.triage_report, args.allow,
            args.unallow, args.allow_folder, args.unallow_folder, args.acknowledge, args.acknowledge_all,
            args.steam, args.acknowledge_steam, args.acknowledge_steam_all,
            args.acknowledge_changed, args.acknowledge_changed_all, args.update_rules,
            args.purge_missing, args.rescan_errors, args.protect, args.unprotect, args.uninstall)),
        "report (it writes the report file)": bool(args.clamav_report or args.triage_report),
        "allow / unallow": bool(args.allow or args.unallow or args.allow_folder or args.unallow_folder),
        "acknowledge": bool(args.acknowledge or args.acknowledge_all),
        "steam (it updates the watch's records)": bool(args.steam),
        "acknowledge-steam": bool(args.acknowledge_steam or args.acknowledge_steam_all),
        "acknowledge-changed": bool(args.acknowledge_changed or args.acknowledge_changed_all),
        "update-rules": bool(args.update_rules),
        "purge-missing": bool(args.purge_missing),
        "rescan-errors": bool(args.rescan_errors),
        "protect / unprotect": bool(args.protect or args.unprotect),
        "uninstall": bool(args.uninstall),
        "--protected (it opens your protected decisions to change them)": bool(args.protected),
        "--sweep (it scans)": bool(getattr(args, "sweep", False)),
        "--no-scan (it records files)": bool(getattr(args, "no_scan", False)),
    }
    named = [what for what, asked in writes.items() if asked]
    if not named:
        return None
    return (f"{', '.join(named)} would change things, so this run was refused. With --read-only, "
            f"only these run: {', '.join(READ_ONLY_COMMANDS)}.")


def _confirm(assume_yes: bool):
    """How --allow, --allow-folder and --acknowledge ask to confirm: --yes
    skips it; without a terminal to ask on (a script, a pipe), it refuses rather than guessing."""
    def ask(prompt: str) -> bool:
        if assume_yes:
            return True
        if not sys.stdin.isatty():
            print("  No terminal to confirm on; add --yes to go ahead without asking.")
            return False
        try:
            return input(prompt).strip().lower() in ("y", "yes")
        except EOFError:
            return False
    return ask


def _print_rules_breakdown(state: dict) -> None:
    """What --update-rules did with ClamAV's body signatures (.ndb)."""
    counts = state.get("counts", {})
    print(f"  Read {state.get('signatures_read', 0)} body signatures (.ndb) in "
          f"{state.get('build_seconds', 0)}s:")
    print(f"    {state.get('covered_by_sweep', 0)} left to the slices, which find them anyway")
    weak = bigrules.WEAK
    print(f"    {sum(counts.values())} became YARA rules ({counts.get('any', 0) + counts.get('any' + weak, 0)} "
          f"for any file, {counts.get('pe', 0) + counts.get('pe' + weak, 0)} Windows executables, "
          f"{counts.get('elf', 0) + counts.get('elf' + weak, 0)} Linux executables)")
    weak_count = sum(n for b, n in counts.items() if b.endswith(weak))
    if weak_count:
        print(f"      {weak_count} of them with fewer than {bigrules.MIN_FIXED_RUN} known bytes in a row, "
              f"searched in a second, slower YARA pass of their own")
    skipped = state.get("skipped", {})
    if skipped:
        print(f"    {sum(skipped.values())} skipped, since they can't be translated exactly:")
        for why, n in sorted(skipped.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"      {n:>7}  {shown(why)}")
    versions = ", ".join(f"{k} {v}" for k, v in sorted(state.get("versions", {}).items()))
    if versions:
        print(f"  Signature databases: {shown(versions)}")


def _print_rules_status(status) -> None:
    if status.ok:
        print(f"[green]✓ {shown(status.message)}[/green]")
    elif not status.failed:
        print(f"[yellow]! {shown(status.message)}[/yellow]")
    else:
        print(f"[bold red]✗ {shown(status.message)}[/bold red]")


def clamd_is_safe(scanner: Scanner) -> bool:
    """Check once, before any file is scanned, that clamd and clamscan can be
    used (Scanner.prepare_clamd). False (with the reason printed) if clamd
    runs as root or as you, or clamscan or its signature folder can't be
    trusted -- Ensign then scans nothing."""
    try:
        scanner.prepare_clamd()
    except ClamdUnsafe as exc:
        print(f"[red]✗ {shown(str(exc))}[/red]")
        return False
    return True


def run_persistence(args: argparse.Namespace, engine, log_path: Path) -> int:
    """--persistence, --acknowledge, --acknowledge-all, against the
    baseline in `engine` (your own database, or with --protected your
    protected decisions)."""
    confirm = _confirm(args.yes)
    if args.acknowledge and not args.acknowledge_all:
        # No package lookups: acknowledging one named entry needs only its
        # state now, and the package check can take a while.
        audit = persistence.run_audit(engine, str(HOME), check_packages=False)
        pending = {e.path for e in audit.new} | {e.path for _, e in audit.changed} | {r.path for r in audit.removed}
        named = [p for p in args.acknowledge if p in pending]
        if named:
            print(f"Acknowledge {len(named)} startup entr{'y' if len(named) == 1 else 'ies'} as "
                  f"{'it is' if len(named) == 1 else 'they are'} now?")
            for path in named:
                print_unwrapped(f"  {shown(path)}")
            if not confirm("Acknowledge? [y/N] "):
                print("Nothing acknowledged.")
                return 0
        persistence.acknowledge(engine, audit, args.acknowledge, log_path)
        return 0
    backend = pkgdb.active()
    if backend.name != "none":
        print(f"Checking startup entries, and asking {backend.label} about new or changed ones "
              f"outside your home folder…")
    audit = persistence.run_audit(engine, str(HOME))
    persistence.report(audit)
    if args.acknowledge_all and audit.pending:
        print()
        if not confirm(f"Acknowledge all {audit.pending} listed above as they are now? [y/N] "):
            print("Nothing acknowledged.")
            return EXIT_PERSISTENCE_PENDING
        count = persistence.acknowledge_all(engine, audit, log_path)
        print(f"[green]✓ Acknowledged {count}.[/green] Log: {shown(log_path)}")
        unreadable = persistence.unreadable_pending(audit)
        if unreadable:
            print(f"[yellow]! {unreadable} couldn't be read, so they stay listed. Acknowledge them "
                  f"with sudo: sudo ensign-scan {'--protected ' if args.protected else ''}"
                  f"acknowledge --all.{shown(trust.sudo_note())}[/yellow]")
            return EXIT_PERSISTENCE_PENDING
        return 0
    return EXIT_PERSISTENCE_PENDING if audit.pending else 0


def run_steam(args: argparse.Namespace, engine, decisions) -> int:
    """--steam, --acknowledge-steam, --acknowledge-steam-all (steamwatch.py).
    The watch is yours: it reads your Steam folders and keeps its records in
    your database. With sudo, only --protected --acknowledge-steam ID, which
    writes the IDs to your protected decisions and reads nothing of yours."""
    confirm = _confirm(args.yes)
    if AS_ROOT:
        if args.protected and args.acknowledge_steam:
            bad = [k for k in args.acknowledge_steam if not steamwatch.valid_key(k)]
            if bad:
                print(f"[red]✗ Not an ID the Steam watch lists:[/red] {shown(bad[0])}. Nothing acknowledged.")
                return 2
            if not confirm(f"Acknowledge {len(args.acknowledge_steam)} Steam watch "
                           f"finding{'s' if len(args.acknowledge_steam) != 1 else ''}? [y/N] "):
                print("Nothing acknowledged.")
                return 0
            count = steamwatch.acknowledge(decisions, args.acknowledge_steam)
            print(f"[green]✓ Acknowledged {count}[/green] (in your protected decisions).")
            return 0
        print("The Steam watch is yours: run it without sudo (ensign-scan steam). In protected mode, "
              "acknowledge with: sudo ensign-scan --protected acknowledge-steam ID ... "
              "(ensign-scan steam prints the command).")
        return 2
    uncovered = steamwatch.watch(engine, HOME)
    findings = steamwatch.open_findings(engine)
    if args.acknowledge_steam and not args.acknowledge_steam_all:
        listed = {f.key for f in findings}
        unknown = [k for k in args.acknowledge_steam if k not in listed]
        if unknown:
            print(f"[red]✗ Not listed now:[/red] {shown(unknown[0])}. Copy the ID from "
                  f"ensign-scan steam. Nothing acknowledged.")
            return 2
        if not confirm(f"Acknowledge {len(args.acknowledge_steam)} Steam watch "
                       f"finding{'s' if len(args.acknowledge_steam) != 1 else ''}? [y/N] "):
            print("Nothing acknowledged.")
            return EXIT_STEAM_PENDING
        steamwatch.acknowledge(decisions, args.acknowledge_steam)
        left = len(findings) - len(set(args.acknowledge_steam))
        print(f"[green]✓ Acknowledged {len(set(args.acknowledge_steam))}.[/green]"
              + (f" {left} still listed." if left else ""))
        return EXIT_STEAM_PENDING if left else 0
    if not findings:
        print("The Steam watch has nothing to show: no Workshop items carrying code, and no updates "
              "or renames worth a look since it started watching.")
        steamwatch.uncovered_note(uncovered)
        return 0
    steamwatch.report(findings, uncovered)
    if args.acknowledge_steam_all:
        print()
        if not confirm(f"Acknowledge all {len(findings)} listed above? [y/N] "):
            print("Nothing acknowledged.")
            return EXIT_STEAM_PENDING
        count = steamwatch.acknowledge(decisions, [f.key for f in findings])
        print(f"[green]✓ Acknowledged {count}.[/green]")
        return 0
    return EXIT_STEAM_PENDING


def _steam_section(engine, config: Config) -> bool:
    """The Steam watch at the end of a scan. True if something is listed.
    A failure is logged, never fails the run."""
    if not config.steam_watch or AS_ROOT:
        return False
    try:
        uncovered = steamwatch.watch(engine, HOME)
        findings = steamwatch.open_findings(engine)
    except Exception as exc:  # a watch failing must not fail the scan, nor go unsaid
        logging.getLogger(__name__).exception("the Steam watch failed")
        reason = f"{type(exc).__name__}: {exc}"
        print(f"[yellow]! The Steam watch couldn't run ({shown(reason)}), so nothing it looks at was "
              f"checked this run. The log file has the details.[/yellow]")
        return False
    steamwatch.report(findings, uncovered)
    return bool(findings)


def _dormant_section(engine, config: Config, paths: list[str] | None = None) -> bool:
    """Files that changed after a long rest, listed until acknowledged (at the
    end of a scan). True if something is listed. dormant_after_days = 0
    turns the listing off (they're still in the history)."""
    if config.dormant_after_days <= 0:
        return False
    rows = [r for r in history.pending_dormant(engine, paths)
            if (days := _rest_days(r.detail or "")) is None or days >= config.dormant_after_days]
    if not rows:
        return False
    print(f"\n=== Changed After a Long Rest ({len(rows)}) ===")
    print("Files whose content changed after they'd been left alone for a long time. Neither the "
          "package manager nor Steam could confirm the new content. If you (or an update you "
          "recognise) changed it, acknowledge it; if not, look at what changed it.")
    for row in rows:
        print_unwrapped(f"  {shown(row.path)}")
        print_unwrapped(f"      [dim]{shown(row.detail or '')}; changed by "
                        f"{history._when(row)}; {shown(row.resolution or 'not checked yet')}[/dim]")
    print(f"Mark one as looked at: {commands.shown_as('--acknowledge-changed')} PATH, or all: "
          f"{commands.shown_as('--acknowledge-changed-all')}")
    return True


def _infected_present(infected: list[dict]) -> bool:
    """Whether any infected file listed is still there, for the exit code. A
    deleted one no longer counts; one Ensign can't reach (a folder that
    can't be entered) still does."""
    return any(not is_gone(os.fsencode(item["filepath"])) for item in infected)


def _package_checks(engine) -> None:
    """The end-of-run check of files that changed, and its section."""
    try:
        result = pkgcheck.run(engine)
    except Exception as exc:   # said; the files stay on the list for the next run
        logging.getLogger(__name__).exception("checking changed files against the package manager failed")
        result = pkgcheck.Result(failed=f"{type(exc).__name__}: {exc}")
    _package_section(result)


def _package_section(result) -> None:
    """Package files that differ from their package, or match it again, and
    what couldn't be checked. No exit code: packaged config files are
    edited on purpose all the time."""
    said = (result.modified or result.restored or result.unowned_new or result.unchecked or result.gone
            or result.failed or result.unavailable)
    if not said:
        return
    shown_count = len(result.modified) + len(result.restored) + len(result.unowned_new)
    print(f"\n=== Package Files Changed ({shown_count}) ===")
    if result.modified:
        print("Files this scan saw change that differ from what their package installed. An edit "
              "you made, or a config file, is expected; anything else is worth a look.")
        for row in result.modified:
            print_unwrapped(f"  {shown(row.path)}")
            print_unwrapped(f"      [dim]{shown(row.detail or '')}[/dim]")
    if result.unowned_new:
        print("New files no package owns, in folders a package owns. Something you installed by "
              "hand, or a build, is expected; anything else is worth a look.")
        for row in result.unowned_new:
            print_unwrapped(f"  {shown(row.path)}")
            print_unwrapped(f"      [dim]{shown(row.detail or '')}[/dim]")
    if result.restored:
        print("Put back: these differed from their package before, and match it again now.")
        for row in result.restored:
            print_unwrapped(f"  {shown(row.path)}")
            print_unwrapped(f"      [dim]{shown(row.detail or '')}[/dim]")
    if result.failed:
        print(f"[yellow]! The package manager couldn't be asked ({shown(result.failed)}).[/yellow]")
    for why, count in sorted(result.unchecked.items()):
        print(f"[yellow]! {count} changed file(s) couldn't be checked: {shown(why)}. They're tried again "
              f"next run.[/yellow]")
    if result.gone:
        print(f"{result.gone} changed file(s) were gone before they could be checked.")
    if result.unavailable:
        print(f"[dim]Package checks of changed files aren't available: {shown(result.unavailable)}.[/dim]")
    print(f"Every package event: {commands.shown_as('--history-all')} --event package-modified")


def _rest_days(detail: str) -> int | None:
    """The days in "untouched for N days before this change"; None when the
    detail doesn't say (then the change is listed, never hidden)."""
    import re
    found = re.search(r"untouched for (\d+) days", detail)
    return int(found[1]) if found else None


def _exit_code(*, infected: bool, unsaved: bool, steam_pending: bool, dormant_pending: bool) -> int:
    """A scan's exit code: infected files first, then results the database
    refused, then the Steam watch, then files changed after a long rest."""
    if infected:
        return EXIT_INFECTED
    if unsaved:
        return EXIT_UNSAVED
    if steam_pending:
        return EXIT_STEAM_PENDING
    return EXIT_DORMANT_PENDING if dormant_pending else 0


def run_acknowledge_changed(args, scanner) -> int:
    """acknowledge-changed PATH ... | --all. Exit 1 if a PATH has nothing
    listed, or the answer is no."""
    rows = history.pending_dormant(scanner.engine)
    listed = {r.path for r in rows}
    targets = sorted(listed) if args.acknowledge_changed_all else args.acknowledge_changed
    unknown = [p for p in targets if p not in listed]
    if unknown:
        for p in unknown:
            print_unwrapped(f"[red]Nothing listed for {shown(p)}:[/red] it isn't among the files listed "
                            f"as changed after a long rest.")
        return 1
    if not targets:
        print("Nothing is listed as changed after a long rest.")
        return 0
    for p in targets:
        print_unwrapped(f"  {shown(p)}")
    if not _confirm(args.yes)(f"Acknowledge {len(targets)} file{'s' if len(targets) != 1 else ''} as "
                              f"looked at? [y/N] "):
        print("Nothing was changed.")
        return 1
    count = sum(history.acknowledge_dormant(scanner.engine, p) for p in targets)
    print(f"[green]✓ Acknowledged {count}.[/green] A later change after another long rest is listed again.")
    return 0


def run_history(args, scanner) -> int:
    """history PATH ... / history: read the status history (history.py).
    Exit 2 for a date or event it can't use, 1 if the history couldn't be
    read, else 0."""
    from datetime import timedelta

    try:
        since = history.parse_day(args.since, "--since") if args.since else None
        until = history.parse_day(args.until, "--until") + timedelta(days=1) if args.until else None
    except ValueError as exc:
        print(f"[red]{shown(str(exc))}[/red]")
        return 2
    if args.event and args.event not in history.EVENTS:
        print(f"[red]--event takes one of: {', '.join(history.EVENTS)} (not {shown(args.event)}).[/red]")
        return 2
    return history.run(scanner.engine, args.history, since=since, until=until, event=args.event,
                       signature=args.signature, json_out=args.json_out)


def run_triage(args, scanner) -> int:
    """triage: checks each file again when clamd is running and safe to
    use; otherwise answers from the record, and says it didn't check."""
    recheck = scanner.clamd.ping()
    if not recheck:
        print("[yellow]! clamd isn't answering, so the files aren't checked again: the answers "
              "come from the last scan.[/yellow]")
    elif not clamd_is_safe(scanner):
        recheck = False   # said why just now; the record still answers
    missing = triage.run(scanner, args.triage, recheck, args.json_out)
    return 1 if missing else 0


def run_triage_report(args, scanner, config) -> int:
    """report triage: checked again when clamd is running and safe to use,
    as triage is; then saved to share (triagereport.py)."""
    recheck = scanner.clamd.ping()
    if not recheck:
        print("[yellow]! clamd isn't answering, so the files aren't checked again: the reports "
              "come from the last scan.[/yellow]")
    elif not clamd_is_safe(scanner):
        recheck = False
    from . import triagereport
    failed = triagereport.run(scanner, config, args.triage_report, recheck, ensign_version())
    return 1 if failed else 0


def run(args: argparse.Namespace, config: Config) -> int:
    greet(config, _task(args))

    try:
        scanner = Scanner(config, read_only=args.read_only)
    except ReadOnlyRefused as why:
        print(f"[red]--read-only:[/red] {shown(str(why))}")
        print("  Nothing was changed.")
        return 2
    scanner.clamscan_debug = args.clamscan_debug
    decisions, log_path = scanner.engine, config.data_dir / "persistence_acknowledged.log"
    if args.protected:
        writer = _protected_writer(scanner)
        if writer is None:
            return 1
        decisions, log_path = writer
    if args.allow or args.unallow or args.allow_folder or args.unallow_folder:
        for path in args.unallow:
            allowlist.unallow(decisions, path)
        if args.unallow_folder:
            allowlist.unallow_folder(decisions, args.unallow_folder, args.signature)
        for path in args.allow:
            allowlist.allow(decisions, path, _confirm(args.yes))
        if args.allow_folder:
            allowlist.allow_folder(decisions, args.allow_folder, args.signature, _confirm(args.yes))
        return 0
    if args.list_allowed or args.list_allowed_all:
        allowlist.list_allowed(scanner.engine, expand=args.list_allowed_all)
        return 0
    if args.acknowledge_changed or args.acknowledge_changed_all:
        return run_acknowledge_changed(args, scanner)
    if args.list_infected:
        list_infected(scanner.engine, paths=args.targets or None, files_per_threat=None,
                      workers=scanner.workers)
        return 0
    if args.persistence or args.acknowledge or args.acknowledge_all:
        return run_persistence(args, decisions, log_path)
    if args.steam or args.acknowledge_steam or args.acknowledge_steam_all:
        return run_steam(args, scanner.engine, decisions)
    if args.triage:
        return run_triage(args, scanner)
    if args.history or args.history_all:
        return run_history(args, scanner)
    if args.triage_report:
        return run_triage_report(args, scanner, config)
    if args.clamav_report:
        if not scanner.clamd.ping():
            print("[red]✗ clamd is not answering on its socket.[/red] The file is scanned again "
                  "before a report is written, so clamd has to be running.")
            print(f"  Socket: {shown(config.clamd_socket)}")
            print("  Start it with: sudo systemctl start clamav-daemon")
            return 1
        if not clamd_is_safe(scanner):
            return 1
        fpreport.make_reports(scanner, config, args.clamav_report, malware=args.malware)
        return 0
    if args.update_rules:
        print("Building YARA rules from ClamAV's signatures. This reads every signature "
              "database, so it can take a minute…")
        status = scanner.prepare_big_rules(by_hand=True)
        _print_rules_status(status)
        if status.rebuilt:
            _print_rules_breakdown(bigrules.read_state(config.data_dir))
        return 0 if status.loaded is not None else 1
    if args.purge_missing:
        scanner.purge_missing()
        return 0
    if args.rescan_errors:
        if not scanner.clamd.ping():
            print("[red]✗ clamd is not answering on its socket.[/red]")
            return 1
        if not clamd_is_safe(scanner):
            return 1
        scanner.rescan_errors()
        return 0
    if args.verify_packages:
        backend = pkgdb.active()
        if backend.name != "none":
            print(f"Checking every installed file against {backend.label}'s records. On a system "
                  f"with many packages this can take a while; Ctrl+C stops it.")
            try:
                result = backend.verify_all()
            except KeyboardInterrupt:
                # subprocess.run has already stopped the package manager.
                print(f"\n[yellow]Stopped. {backend.label} was only reading files; nothing was changed.[/yellow]")
                return 130
            package_report(scanner.engine, result, backend)
        else:
            print(f"[yellow]Package verification isn't available: {shown(backend.reason)}. Skipping.[/yellow]")
        return 0
    if args.suggest_fixes:
        suggest_fixes(scanner.engine, paths=args.targets or None)
        return 0
    auto = " (auto)" if config.max_workers <= 0 else ""
    workers = scanner.workers
    print(f" Workers:  {workers}{auto}")
    if config.never_open_credentials:
        print("[yellow]! never_open_credentials is on: SSH keys in ~/.ssh, saved-password "
              "databases and gcloud's credential databases in their usual places aren't "
              "scanned when their header checks out. Anything running as you can write "
              "there.[/yellow]")
    scan = not args.no_scan

    if scan and not scanner.clamd.ping():
        print("[red]✗ clamd is not answering on its socket.[/red]")
        print(f"  Socket: {shown(config.clamd_socket)}")
        print("  Start it with: sudo systemctl start clamav-daemon")
        return 1
    if scan:
        if not clamd_is_safe(scanner):
            return 1
        print("[green]✓ clamd is up.[/green]")
        if config.signature_max_age_days > 0:
            sig_age = scanner.clamd.signature_age_days()
            if sig_age is not None and sig_age > config.signature_max_age_days:
                print(f"[yellow]! Virus signatures are {sig_age} days old "
                      f"(threshold: {config.signature_max_age_days}). Run: sudo freshclam[/yellow]")
        if args.sweep or config.sweep_huge_files:
            # Before the scan, so a failed rule update is the first thing
            # you see, not something buried after hours of scanning.
            _print_rules_status(scanner.prepare_big_rules())
        print()

    # Before the scan: a file whose allowance is gone counts as infected
    # again, and so gets scanned again (allowlist.reconcile).
    regained = allowlist.reconcile(scanner.engine)
    findings.tidy(scanner.engine)
    if regained:
        print(f"[yellow]! {regained} file{'s' if regained != 1 else ''} recorded as allowed "
              f"{'have' if regained != 1 else 'has'} no allowance any more, so "
              f"{'they count' if regained != 1 else 'it counts'} as infected again.[/yellow]")

    targets = args.targets or config.scan_targets
    start = time.time()
    print("=== Starting Scan ===")
    unreadable: dict[str, str] = {}
    missing: set[str] = set()
    for target in targets:
        print(f"\nChecking [violet]{shown(target)}[/violet]:")
        stats = scanner.scan_tree(target, scan=scan)
        unreadable.update(stats.unreadable_dirs)
        missing |= stats.missing

    print(f"\nExecution time: {time.time() - start:.1f} seconds")

    if scan and not args.skip_rescans:
        print("\n=== Processing Rescans ===")
        scanner.rescan_infected()
        scanner.rescan_errors()
        if config.rescan_after_days > 0:   # 0 turns it off, like the other settings
            scanner.rescan_stale()
    if scan and (args.sweep or config.sweep_huge_files):
        print("\n=== Sweeping Files Too Large for ClamAV ===")
        scanner.sweep_huge([str(t) for t in targets])

    summary = scan_summary(scanner.engine, paths=args.targets or None)
    if missing:
        print(f"Broken symlinks / vanished files skipped: {len(missing)}")
    error_summary(scanner.engine, paths=args.targets or None)
    incomplete_report(scanner.engine, paths=args.targets or None)
    unreadable_report(unreadable)
    integrity_report(scanner.integrity_changes)
    unsaved_infected = [u for u in scanner.unsaved if u.status == "infected"]
    evidence.refresh(scanner.engine)   # second opinions on what's flagged, for the report below
    try:
        history.explain_dormant(scanner.engine)   # files changed after a long rest: explained, or listed
    except Exception as exc:   # said; the rows stay "not checked yet" and are listed
        logging.getLogger(__name__).exception("explaining dormant changes failed")
        reason = f"{type(exc).__name__}: {exc}"
        print(f"[yellow]! Files that changed after a long rest couldn't be checked against the package "
              f"manager and Steam ({shown(reason)}); they're listed as not checked yet.[/yellow]")
    infected = list_infected(scanner.engine, paths=args.targets or None,
                             more_elsewhere=bool(unsaved_infected), workers=scanner.workers)
    format_mismatch_report(scanner.engine, paths=args.targets or None)
    allowlist.new_in_allowed_folders(scanner.engine, paths=args.targets or None)
    allowlist.allowed_report(scanner.engine, paths=args.targets or None)
    # The Steam watch is about everything you scan, so a run of chosen paths skips it.
    steam_pending = False if args.targets else _steam_section(scanner.engine, config)
    dormant_pending = _dormant_section(scanner.engine, config, paths=[str(t) for t in args.targets] or None)
    _package_checks(scanner.engine)   # files the scan saw change, against the package manager
    # Results the database refused are reported (and alerted on) from memory,
    # so a failed save can never turn a detection into "nothing found".
    infected += unsaved_report(scanner.unsaved)
    if unsaved_infected:
        summary = {**summary, "infected": summary.get("infected", 0) + len({u.path for u in unsaved_infected})}
    suggest_fixes(scanner.engine, paths=args.targets or None)
    notify.send(summary, infected, config.infected_alert_seconds,
                only_when_gaming=config.infected_alert_only_while_gaming,
                interactive=sys.stdin.isatty(),
                state_path=config.data_dir / "alert_state.json")

    print("\n=== All Scans Finished ===")
    print("-" * 71)
    print(" All finished.")
    print(" Feel free to call upon me again.")
    print("     — Ensign")
    print()
    global _ended_with_gap
    _ended_with_gap = True
    # Non-zero when something needs attention, so a script or a scheduled
    # run can act on it: infected files (in the database or unsaved) first,
    # then results missing from the database. An infected file that has
    # since been deleted is still listed above, but no longer counts here.
    return _exit_code(infected=_infected_present(infected),
                      unsaved=bool(scanner.unsaved), steam_pending=steam_pending,
                      dormant_pending=dormant_pending)


if __name__ == "__main__":
    raise SystemExit(main())

# Roadmap

Where Ensign is headed. There are no dates, and plans can change. Details live in GitHub issues; this page stays short.

Want something that isn't here? [Open a feature request](https://github.com/WolfdeerNerd/ensign-scan/issues/new/choose). Want to build it? See [CONTRIBUTING.md](CONTRIBUTING.md).

## What won't change

Every feature has to fit these criteria:

- **Everything stays local.** No file, hash or result leaves your machine. Ensign never uploads anything or looks anything up online.
- **Ensign only advises.** It never changes permissions, config files or anything else on your system. It tells you what it found and what you could do. The one thing it changes is its own files: its database, its logs, and, when you ask with `sudo ensign-scan --protect`, root's copies of your config and decisions. With `--uninstall`, it deletes them, and only them.
- **Fewer false positives over wider coverage.** A warning should mean something. Ensign would rather miss a borderline case than cry wolf.
- **Never "clean" or "allowed" without a real check.** A file that couldn't be scanned fully is reported as such, never as clean, and anything Ensign couldn't verify is reported as not checked. A file counts as allowed only when every signature found in it is one you allowed.
- **Thorough over fast.** Ensign takes as long as a check needs: no caps, sampling or early give-ups to save time. Long work is logged while it runs, never stopped for being slow. A limit it can't avoid (ClamAV can't scan a file past 2 GiB, say) is stated, never treated as clean. How much of your machine a scan uses is still yours to set (`cpu_share`).

## Next

Decided, in this order:

- **Your own YARA rules.** Custom rules, written from scratch, for payloads hidden inside ordinary files, checked on every file as a second check alongside ClamAV. They will use yara-x, which the sweep already uses for files too large for ClamAV.

## Planned

Decided, no order yet:

- **More persistence checks.** udev rules, `modules-load.d`, `sudoers.d` and PAM, in the persistence audit (`--persistence`). Later, the audit as part of every run, once it's quiet.
- **Reports for Ensign's own mistakes.** A scrubbed report for Ensign's GitHub detection form, like `--clamav-report` does for ClamAV.
- **More known-origin sources.** Second opinions like the package manager's and Steam's, from other places that keep per-file hashes on your machine: Epic (through Legendary or Heroic), GOG and Flatpak. Like those two, a match shows where a file came from, never that it's safe.
- **More evidence in reports and triage.** Whether ClamAV's default size limits would reach the match, and who signed the file (for Windows programs). Which parts of the signature matched, and where, are in `triage` already.
- **A steadier ETA.** The time estimate still swings a lot during large-file scanning.
- **Scheduled scans.** A service that runs Ensign regularly, without a flood of alerts, especially while you're gaming.
- **Status history.** A record of each file's status changes over time, so you can see which files or threats come up most often.
- **AUR package.**

## Pending review

Being looked at before it's decided either way:

- **clamd optional.** Since 0.12.1 every verdict comes from `clamscan`, and clamd is asked only for its signature version, signature folder and memory use. Those could come from the signature files themselves, so a machine without a running clamd could still scan.

## Ideas

Not decided. Discussion welcome:

- **Import saved decisions.** `--uninstall` can save your allowances and acknowledged startup entries to a JSON file; reading that file back in after a reinstall, checked entry by entry against the files as they are then.
- **Name the provider of `.UNOFFICIAL` signatures** in `--clamav-report`, by finding which signature file the name comes from.
- **Hidden payloads.** Files that go beyond their normal scope.
- **Temp and RAM-backed folders.** Scan `/tmp`, `/var/tmp`, `/dev/shm` and `/run/user/<uid>`, where anyone can write and malware is often staged, and look again at excluding `~/.cache`. Ensign skips files that vanish before it reaches them, which is right for ordinary churn, but in a temp folder a file that ran and deleted itself looks the same, so these folders would report such files instead of skipping them quietly. Shared folders hold other users' files, which Ensign can't open, so the report would say so. Programs that run from RAM and delete their own file need a look at running processes, which needs its own research.
- **Folder-level secrets detection.** Treat a folder as a secrets store when most of its files look like credentials.
- **Looking inside archives over 2 GiB.** Open zip and tar archives ClamAV can't scan whole, and hand it each member. An experiment showed it works; see [`docs/Large_Files_Research.md`](docs/Large_Files_Research.md).
- **A graphical interface,** if people want one, in a way that honors ClamTk.
  - **Scan from your file manager:** a small button in your file manager (Dolphin, Nautilus and the like) that scans the folder you have open.

## Not planned

These come up, but don't fit the rules above:

- **Online lookups** (VirusTotal, MalwareBazaar and the like): they send data off your machine.
- **Ensign fixing things itself,** such as permissions. A separate, optional tool that uses Ensign may do this one day, but Ensign itself will keep only advising.
- **Becoming a general-purpose antivirus.** Ensign grows step by step, where a real gap shows up.

## Requested by users

Open feature requests: [issues labelled `enhancement`](https://github.com/WolfdeerNerd/ensign-scan/issues?q=is%3Aissue+is%3Aopen+label%3Aenhancement).

# Changelog

What changed in each release of Ensign, newest first. Each entry is written in the pull request that bumps the version. Releases before 0.10.0 are described on the [GitHub releases page](https://github.com/WolfdeerNerd/ensign-scan/releases).

Versions follow `major.minor.patch`: a new feature bumps the middle number, a fix or a cosmetic change the last one.

## Unreleased

### Added
- `--read-only`: a run that changes nothing, for AI agents and scripts. Any command that would write is refused up front (exit code 2); the database is opened with SQLite's read-only mode, and nothing is created or upgraded; no logs, starter config or lock file are written. Works with `triage`, the lists, `persistence`, `verify-packages`, `suggest-fixes` and `diagnostics`.
- `docs/Agent_Guide.md`: how an AI agent should use Ensign on someone's machine. Which commands are safe to run, every field of `triage --json` and how to describe each verdict, common requests step by step, and what an agent must never do on its own. A test keeps it in step with the commands and the JSON.
- `ensign-scan report` works for files too large for ClamAV that the sweep flagged: the report is about the slice clamd flagged, which reproduces the detection on its own. No copy is written; the submit steps stream the slice from the file to `clamsubmit`.
- `ensign-scan report PATH --malware`: a report for ClamAV's malware form, for a file ClamAV calls clean that you believe is malware. A file ClamAV already flags is refused, since the form is for what ClamAV misses.
- A quick check for personal information inside a file: your username, real name, hostname or home folder's path, email addresses, and common credential formats. `triage` shows it, and the infected and allowed lists warn under each file that has any. It never prints the values themselves, and never claims a file holds nothing personal.
- `ensign-scan triage PATH`: everything Ensign knows about a file it has scanned, worked out fresh: how much of it was checked, what flagged it, where it came from, what ClamAV says now, and what that points to, with reasons. It also looks the signature up in ClamAV's databases, decodes it, and shows where in the file it matched, for every kind of signature that has bytes to point to. `--json` gives the same facts for scripts and AI agents, with nothing else on stdout.
- The sweep checks ClamAV's whole-file hash signatures. ClamAV only applies them to files it scans whole, so files over 2 GiB never got them. The sweep now compares each file's hashes against the signatures that could match a file that large (few do), following ClamAV's allowlists and ignore lists.
- The Steam watch: every scan reads Steam's files and lists what needs a look, until you acknowledge it. **Workshop items carrying code** (programs, scripts or password-protected zips; static content shouldn't need any), **updates worth a look** (a small update that adds a program or script or changes a program, or an update that adds scripts) and **renamed games**. New commands `ensign-scan steam` and `ensign-scan acknowledge-steam ID | --all` (`--steam`, `--acknowledge-steam`, `--acknowledge-steam-all`), and exit code 5 when something is listed. In protected mode, acknowledging needs `sudo --protected`. `steam_watch = false` turns it off. Reads only: it never changes anything of Steam's.
- A second opinion from Steam: a flagged file in a Steam game folder is looked up in Steam's own record of that game (the depot manifests in `depotcache`, which list every file of your installed build with its SHA-1). When the record has the file with exactly these bytes, the report says it **matches Steam's build**: where it came from, not that it's safe, since games have shipped malware inside their official Steam builds. When ClamAV also names a known malware family (Vidar, Lumma, StealC, DarkKomet...), that line is a **warning** instead. When the record lists the file with other contents, the report says so. Steam Workshop content gets its own caveat, and Proton prefixes and the shader cache get no line. Local and read-only: nothing is downloaded, and only the flagged file is hashed. It never changes a verdict.

### Changed
- The logo is now a sunset gradient, purple to pink to orange, running diagonally from the top-left corner to the bottom-right. That covers the README's two versions (with darker shades for light mode) and the greeting on terminals with exact colors (truecolor or 256 colors). A terminal with only the 16 basic colors keeps the cyan letters and grey shadow in its own shades, and `NO_COLOR` still turns the colors off.
- The sweep builds its YARA rules from ClamAV's databases each time a run has a file to sweep, and reads ClamAV's hash signatures from them each time too. They used to be read from copies in your data folder, which anything running as you could edit to remove the one signature that matches it. ClamAV's databases are root's. A build that fails means no YARA pass that run, said in red, rather than falling back to the old copy. The `yara/` folder is now only a copy for you to read, and the hash-signature cache is deleted.
- Every signature in a flagged file is found, not only the first. ClamAV stops at the first match, so a false positive you allowed could hide a second, different detection in the same file. Now a file clamd flags is also checked by `clamscan --allmatch` (clamd has no equivalent that works with the open file Ensign hands it), large files are always scanned with `--allmatch`, and the sweep goes through every slice and runs its YARA pass even after a hit. Each signature is recorded, and a file counts as allowed only when every one of them is: `allow` lists them all and allows them together, `allow-folder` allows the one you name. The infected list shows "Also flagged by", `triage` lists them (JSON: `detection.also`) and treats a known malware family in any of them as real, and `report` says when there's more than one.
- `snapshot_roots` is retired. It skipped the files in a folder whose own times hadn't changed, so a file edited in place inside one wasn't noticed until the next rescan (up to 7 signature updates or 90 days later). Every file is now checked on every run. A config that still sets it loads as before, with a note that it no longer does anything.
- Nothing is given up on for taking too long. A `clamscan` run used to be stopped after a time allowance based on its files' size, and the sweep's YARA pass after an hour per file. Both now run to the end, however long that takes. Instead, the log says every five minutes that the work is still going, and how long it took once it ends. Files whose YARA pass timed out before are swept again on the next run.
- `clamscan` now scans every file inside an archive (ClamAV stops at 10,000 by default) and unpacks archives within archives as deep as ClamAV allows, 100 levels (17 by default). Deeper is still reported as not fully scanned. The other limits inside a file, which protect memory, keep ClamAV's values.
- A sweep hit whose YARA pass doesn't finish is checked again on the next run, rather than waiting for the usual re-sweep schedule.
- The greeting says what the run is about to do ("will be drafting your report", "will be looking into your file") instead of always "start scanning your system".
- Fuller false-positive reports (`ensign-scan report`). The report now names the Steam game and what Steam's record says, and also names a package for a file it owns that was changed or couldn't be compared. It adds the date Ensign first flagged that exact content. The report no longer names Ensign, so it doesn't narrow down who sent it. When the checks support it, the "why" section starts with a draft for you to check. When they point the other way (a known malware family's name, a file that differs from what Steam or the package installed), a warning appears on screen before the submit steps, and no draft is offered. The submit steps also suggest an email address that isn't tied to your Steam account. On screen, a report now starts with a warning: what submitting means (Cisco keeps the file indefinitely), what Ensign's personal-information check found in the file, and how to fill in ClamAV's name and email fields. The report also says which kind of signature it is and where it matched.

### Fixed
- "Likely false positive" from the package manager now needs the file, and every folder above it, to belong to root with no one else able to write to them. The package manager checks the file a moment after Ensign hashed it, so whoever could write there could have put the package's own file back just for the check. Such a file now gets "couldn't be compared". `triage` also hashes the file again after the package manager answers, as the scan already did, and drops an answer about other content.
- A command Ensign suggests for you to paste (`allow`, `unallow`, `list infected`, `report` and others) lost anything in square brackets in its `--config` path on screen, so a config in a folder like `my [configs]` was printed as a different path, and pasting the command used another config; a path containing `[/b]` stopped the command with an error. These commands are now printed exactly.
- When the run lock is held, Ensign names the process the system says holds it, with its command line, instead of the process number written in the lock file, which whoever holds the lock wrote. If that process doesn't look like Ensign, the run says so in red: anything running as you could hold the lock to keep every run, scheduled ones included, from starting.
- An older Ensign run on a database a newer one made warns that it may not read all of its records correctly.
- A file name containing `[` and `]` (rich's markup) could stop `ensign-scan report`, and the large-file sweep, with an error, when the file couldn't be opened: Python puts the file's path into the error message, which was printed unescaped. Such messages, and the package and game names in a report's cautions, are now escaped like file names always were.
- The large-file sweep now checks that the file it swept is the one its record describes: it computes the file's SHA-256 alongside the slices (rather than taking the record's) and checks the file's size and times again afterwards. A file that changed while it was swept, or whose record doesn't match it, gets no "nothing found" verdict; it's scanned and swept again on the next run. A hit is still recorded, since it was found in the file's own bytes.
- A swept file's notes say how many were left out, when there are more than five.
- A threat name ending in `.UNOFFICIAL` (a third-party or your own signature set) is decoded like any other: the family name no longer includes the suffix, the signature number and revision are read, and the explanation says where the name comes from.

## 0.11.0

### Added
- **Commands, in the style of pipx or git.** `ensign-scan allow PATH`, `ensign-scan list infected`, `ensign-scan uninstall` and the rest: each is the same run as its original option (`--allow PATH`, `--list-infected`, `--uninstall`), and every original option keeps working. `ensign-scan help` lists them, grouped, and `ensign-scan help COMMAND` explains one. A first word that's a command is the command, unless a file or folder by that name is where you are: then Ensign asks which you meant, and shows `./NAME` for the folder and the original option for the command.

### Changed
- `--help` shows the commands first, then the options in groups (scanning, results, decisions, checks, setup).
- The commands Ensign suggests in its output use the new form: `ensign-scan allow PATH`, `ensign-scan list infected`, `sudo ensign-scan --protected unallow PATH`. The original options they stand for still work.
- The README's disclaimer now says plainly that most of the code was written by Claude under the author's direction, and a short Transparency section points to Ensign's documented limits.

### Fixed
- Under `sudo`, the commands Ensign suggests start with `sudo`, so pasting one acts on root's records and decisions, the ones that run used. In protected mode, the hint for listing a folder's infected files no longer adds `--protected`, which that command refuses.
- A run given `--config` now includes it in the commands it suggests, so pasting one acts on the same config and database.
- `uninstall`, in a `data_dir` that isn't Ensign's alone (your home, say), could delete a folder of yours by its name: a `logs`, `yara` or `clamav-reports` folder, or a `system.db` some other program made. There it now deletes only files Ensign is known to write (`logs/ensign-*.log`, its YARA rules, its reports), and the database and the files beside it only when the database is Ensign's. A folder goes only if that leaves it empty.
- `uninstall` with `sudo` no longer saves other users' protected decisions into your home when you ask it to save yours: only root's own and your own.
- `uninstall` points out an Ensign folder that is a link to somewhere else, and leaves it, rather than skipping it without a word.
- `uninstall` given `--config` (or `$ENSIGN_CONFIG`) also removes Ensign's files from that config's `data_dir`, and names the config file itself, which it leaves for you.
- `uninstall`, in a shared `data_dir`, no longer removes an empty `logs`, `yara` or `clamav-reports` folder that never held Ensign's files: only folders that its own deletions emptied.
- `uninstall` with `sudo` no longer skips root's `data_dir` when its name only starts like `/var/lib/ensign-scan` (`/var/lib/ensign-scan2`, say). And when `/var/lib/ensign-scan` isn't root's (so it's left alone), the decisions in it aren't offered for saving either.
- File names with Unicode that reorders or breaks a line without showing anything (right-to-left override, the directional isolates and marks, the line and paragraph separators) are now written out as `\u202e` and so on, everywhere Ensign shows a name: the terminal, the log, notifications. `invoice<U+202E>fdp.exe` can no longer pass itself off as `invoiceexe.pdf` in a report.
- A command Ensign suggests for a file whose name has a control character or such Unicode in it can be pasted again: the name is written in the shell's `$'...'` form, which bash and zsh turn back into the exact name.
- `rescan_after_days` set very high (a million days, say) crashed the run at the end of the scan; now nothing is stale. Set to 0, it rescanned every file on every run; now 0 turns it off, like the other settings. The example config now explains it.

## 0.10.0

### Added
- **Findings and engines.** Every hit now records which engine found it (ClamAV, or the sweep's YARA pass, `clamav-yara`), for which content, and whether it's open, allowed or gone. An allowance covers only the engine it was made for, so a hit from another engine is flagged.
- **A second opinion from your package manager.** At the end of a scan, Ensign asks pacman, dpkg or rpm about each flagged file. One a package installed, still unchanged, is labelled "Likely false positive" under the file; it stays flagged until you decide. `--clamav-report` names the package.
- **`ensign-scan --uninstall`.** Deletes everything Ensign made (with `sudo`, root's files too), after listing it and asking you to type `uninstall`. Offers to save your decisions to a file first, and says how to remove the program itself.

### Changed
- **yara-x is installed with Ensign,** for the sweep's YARA pass. `pipx upgrade ensign-scan` adds it to an existing install; `ensign-scan[yara]` still works.
- **A check that fails never clears a hit.** An error on a flagged file whose content hasn't changed keeps its verdict, shown as "Last check" in the infected list. A re-sweep that couldn't recheck the part that found a hit leaves it in place.
- The README has a "False Positives" section of its own, and its end is reordered.

### Fixed
- An allowance table rebuild interrupted by a crash could lose every allowance. It's now one transaction.
- The protected decisions file, and configs Ensign writes, could be left half written by a crash. They're now complete or not there.
- A large-file sweep that couldn't finish cleared an earlier hit.

### Upgrading
- On the first start, the database is upgraded once. Any `sudo ensign-scan` command upgrades protected users' decisions files.
- A large file the sweep's YARA pass flagged, and that you allowed before 0.10.0, is flagged once more: old allowances are ClamAV's. Check it, then allow it again.

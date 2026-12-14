# Per-file status history: design

December 2026. Research: `docs/Status_History_Research.md`.

## Intent

Ensign remembers what happened to a file, not only what it is now, without the database growing with ordinary file churn. A history line is written when something a person would want to look back on happens: a file becomes flagged or unflagged, a file that was ever flagged changes or moves, or a file that shouldn't change does.

**Goals:** answer "what happened to this file, and when", "what was flagged, by date", and "did a file that shouldn't change, change"; growth tied to detections, not to how many files change; nothing lost silently.
**Non-goals:** a record of every change to every file; real-time monitoring; sending anything; replacing `findings` (which stays the record of open hits).

## Approaches considered

- **A. Record only what matters (chosen).** Growth follows detections, whatever the churn.
- **B. Record everything, expire routine lines.** Bounded, but a large move writes a line per file, and the expiry is a setting people have to understand.
- **C. Record everything forever.** Ruled out by the research's measurements.

## What gets recorded

| Event | When |
|---|---|
| `status` | A file becomes flagged (infected or allowed) or unflagged, or a file that was ever flagged gets any other verdict |
| `flagged-changed` | A file that was ever flagged has new content (old and new hash kept) |
| `moved` | A new path has content that was flagged at a path that's gone (both paths kept) |
| `copied` | The same, with the earlier path still there |
| `gone` | The record of a file that was ever flagged is removed by `purge-missing`; its history stays |
| `dormant-changed` | A file untouched for 9+ months changes; listed until acknowledged unless the package manager or Steam's record confirms the new content |
| `steam` | The Steam watch lists a finding for the first time (its ID and what it found) |
| `package-modified` | A file whose content changed in a scan differs from what its package installed |
| `package-restored` | A file with a `package-modified` line matches its package again |
| `package-unowned-new` | A new file that no package owns appears in a folder a package owns (`/usr/bin`, say) |

Never recorded: a new clean file, a clean file changing and staying clean, a clean file moved, a rescan with the same verdict, a signature update.

Moves and copies are matched only against content that was flagged (lines whose verdict after was infected or allowed). A once-flagged file later cleaned to common content doesn't make every file with that content a copy of it.

## Storage

A `history` table: when, the event, the path then (`other_path` for moves and copies), the verdict before and after, the content's hash and the previous one, the engine and signature, a short detail, and `acknowledged_at` for listed events. Indexed by (path, time), time, and hash.

- Keyed by path and content, never by the file record's id: SQLite can give a deleted record's id to the next new file.
- Made by `create_all` on existing databases. Hits already known (`findings`) are copied in once (data version 7), dated when each was first seen, marked as from before the history was kept.
- Kept forever: its size follows detections.
- A credential file's hash isn't kept, so its content changes and moves can't be told; its verdict changes are recorded.
- Root's runs keep their own history in root's database, as they keep their own records.

## Other sources

**The Steam watch.** Acknowledged IDs are kept in their own table, dated and never removed. What's lost today is the description of a finding: its row is deleted when the game is uninstalled or the Workshop item changes. So the watch writes a `steam` line the first time it lists an ID, with what it found. The watch always runs as you and holds the run lock (in a scan, or `ensign-scan steam`), so this works in protected mode too. A Workshop item whose code changes gets a new ID, and so a new line.

**The persistence audit.** No history lines. `persistence` is read-only (it changes nothing, skips the run lock, and runs under `--read-only`). Every acknowledgment is already written to `persistence_acknowledged.log` with its time, path, hash and owner; in protected mode root owns that log, so programs running as you can't edit it.

**Acknowledgments.** No line at acknowledgment time, in either mode. In protected mode root writes acknowledgments to its own copy of your decisions and never writes to your database, so a line could only be written in one mode, and the history would mean different things in each.

**The package manager.** `verify-packages` stays read-only and writes nothing. Instead, a scan asks the package manager about the files it saw change:

- Each file whose content changed since its last record, and each new file under a scan target that already had records before this run, goes on a list of files to check. That keeps a target's first scan from asking about every file in it.
- The list is a table (`package_checks`: path and hash), written in the same transaction as the file's record. At the end of the run, one batched lookup (`pkgdb.origins`, then `evidence.package_answer`, the check dormant changes use): who owns each file, a check of only those packages, and Ensign hashing the file again so the answer is about the content it saw.
- Modified: a `package-modified` line (package, reason, new hash). Modified again to other content: another line.
- Matches its package, after a `package-modified` line: `package-restored`. A reinstall that puts a modified file back can no longer erase that it was modified.
- Matches its package, with no earlier line: nothing. That's an ordinary update.
- A new file no package owns, in a folder a package owns: `package-unowned-new`.
- A file is taken off the list only when it gets one of those answers, or when it's gone (counted in the section). When its content changes again, the new content replaces it.
- New `package-modified` and `package-unowned-new` lines get a section at the end of the scan. No exit code: packaged config files (`/etc/fstab`, say) are edited on purpose often, so they're recorded, marked as config, and an exit code would fire all the time.

## Measuring a long rest

A long rest was first measured from the modification time Ensign last recorded. That time is the file's own, and anything that can write the file can renew it: `touch` it, wait for a scan to record the fresh time (the content is the same, so nothing else happens), and only then change the content. The change no longer looked rested.

So each file record keeps `content_since`: when Ensign first saw the file's current content.

- A new record: the file's modification time, but never later than now.
- The content is the same (only the time or other details changed): `content_since` stays. Renewing the time doesn't renew the rest.
- The content changed: the rest is now minus the old `content_since`; then `content_since` becomes the new modification time, but never later than now. A file's time can only make it older (more alarms, not fewer); a time in the future counts as now.
- Upgrade: existing records start from their stored modification time, the best Ensign knows. A file whose time was renewed before this version keeps that time.
- Only the scanner's save changes a stored hash (checked: the other write only blanks the hash of credential files, which can't be told apart anyway), so `content_since` moves only there.

## How it fails

- **A history line is written in the same transaction as the verdict.** If it can't be written, neither is the verdict, and the file is reported as not saved (the existing unsaved-results report); the next run tries again.
- A missing history means "not recorded" (before the upgrade, or a credential file), never "never flagged".
- **A package check never fails toward "matches".** Only the package manager's "checked and unchanged" counts. "Owned, but couldn't be compared" (a file you can't read, say), no answer, an error, a timeout or output Ensign can't parse leaves the file on the list: tried again next run, and counted in the scan's section with the reason. A check that fails doesn't fail the scan.
- No package manager on the system: nothing goes on the list, and the scan says once that package checks aren't available, and why.

## Limits

- Malware running as you can edit or delete your history, like every record (README, Malware running as you). A run with `sudo` keeps root's own.
- A flagged file moved and edited before the next scan looks like a new file plus a gone one; the `gone` line stays.
- Package checks only see what scans see: a file outside the scanned folders is never checked, and a change to permissions or owner that leaves the content the same isn't seen.
- Run as you, files only root can read stay on the list as "couldn't be compared"; a `sudo` scan checks them.
- A file changed and put back between two scans is never seen changing.

## Tests (`tests/status_history_test.py`)

1. A first scan records the hit and nothing for clean files.
2. Churn writes nothing: clean files edited, new clean files, a rescan.
3. Any change to a once-flagged file is recorded, with old and new hash.
4. Allowing a file is a status change.
5. A flagged file moved gets `moved`, with both paths; a copy gets `copied`; a clean file moved writes nothing.
6. A purge keeps a flagged file's history and adds `gone`; nothing for clean files.
7. A history line that can't be written leaves the verdict unsaved and reported; the next run saves both.
8. Hostile names (escape sequences, a right-to-left override, undecodable bytes) are kept exactly.
9. Past hits are copied in once, at the upgrade.
10. A hundred thousand ordinary new and changed files write nothing.

## Order

1. The table, the events from scans, the same-transaction rule, the import of past hits.
2. A `history` command (one file, or a date range with counts per signature), JSON, and a section in `triage`. Triage's "History" section and JSON `history` field already describe a command-history file, so this one needs another name.
3. `dormant-changed`, listed until acknowledged, with its own exit code.
4. The `steam` line, and this doc brought up to date. (Built: a dormant-changed line also no longer counts as a file being flagged; only verdict events do.)
5. Package checks of changed files: the list, `package-modified` and `package-restored`, the scan's section. (Built: no setting of its own; `package_verification = "off"` turns it off with the rest of package checking.)
6. New files: the folder lookup and `package-unowned-new`. (Built with one change: a new file is listed under a scan target that had records before this run, not only in a folder that had records. The folder rule left a new file in a new folder, `/usr/lib/new/x.so`, unchecked. Limit kept: only the folder the file is in is asked about, so that file is checked against `/usr/lib/new`, which no package owns, and isn't listed; asking further up would list every new file in a home folder, since `/home` belongs to a package.)

## What was checked (package checks)

- **The riskiest claim: the cost.** A day of ordinary use can change over a hundred thousand files, and each goes through the owner lookup (`pacman -Qo`, 200 paths per call). If that turned a daily scan from minutes into hours, the design would need another look. **Checked:** the owner lookup for 10,000 random files from `/usr` and a home folder took about 3 seconds (pacman 7.1, an Arch desktop with about 600 packages, run as the user), so about 45 seconds for a hundred thousand. Not measured: the check of the owning packages (`pacman -Qkk` for just those packages), which grows with how many packages an update touched.
- **A folder has many owners.** `pacman -Qo /usr/bin` prints one line per package that owns it (about 600 there), with the folder written with a trailing slash (`/usr/bin/ is owned by bash 5.3-1`). The owner lookup keeps only paths printed back exactly as asked, so today a folder comes back "unknown" (never "unowned"). `package-unowned-new` needs a folder lookup that asks with the trailing slash and takes "owned by at least one package".
- **A file the package manager can't read.** pacman's source (`src/pacman/check.c`, read from a mirror) prints "failed to calculate SHA256 checksum" for such a file and counts it as altered. Not tested on a real system: on the machine used, every file of the packages tried was readable to the user. It doesn't decide anything here: Ensign takes "matches its package" only after hashing the file itself and getting the content the package manager answered about (`evidence.package_answer`), and a file it can't read comes back "couldn't tell".

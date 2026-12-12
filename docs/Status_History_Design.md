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
| `dormant-changed` (planned) | A file untouched for 9+ months changes; listed until acknowledged unless the package manager or Steam's record confirms the new content |
| `persistence`, `steam`, `package-modified` (planned) | The persistence audit, the Steam watch or package verification lists something |

Never recorded: a new clean file, a clean file changing and staying clean, a clean file moved, a rescan with the same verdict, a signature update.

Moves and copies are matched only against content that was flagged (lines whose verdict after was infected or allowed). A once-flagged file later cleaned to common content doesn't make every file with that content a copy of it.

## Storage

A `history` table: when, the event, the path then (`other_path` for moves and copies), the verdict before and after, the content's hash and the previous one, the engine and signature, a short detail, and `acknowledged_at` for listed events. Indexed by (path, time), time, and hash.

- Keyed by path and content, never by the file record's id: SQLite can give a deleted record's id to the next new file.
- Made by `create_all` on existing databases. Hits already known (`findings`) are copied in once (data version 7), dated when each was first seen, marked as from before the history was kept.
- Kept forever: its size follows detections.
- A credential file's hash isn't kept, so its content changes and moves can't be told; its verdict changes are recorded.
- Root's runs keep their own history in root's database, as they keep their own records.

## How it fails

- **A history line is written in the same transaction as the verdict.** If it can't be written, neither is the verdict, and the file is reported as not saved (the existing unsaved-results report); the next run tries again.
- A missing history means "not recorded" (before the upgrade, or a credential file), never "never flagged".

## Limits

- Malware running as you can edit or delete your history, like every record (README, Malware running as you). A run with `sudo` keeps root's own.
- A flagged file moved and edited before the next scan looks like a new file plus a gone one; the `gone` line stays.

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
4. The persistence, Steam and package events.

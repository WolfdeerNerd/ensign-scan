# Per-file status history: research

December 2026. Design: `docs/Status_History_Design.md`.

## The question

Ensign kept only each file's latest state: a file that was flagged in March and clean in April showed "clean", with no trace of March. A history should answer:

1. What happened to this file, and when?
2. Which files and threats come up most often, by date?
3. Did a file that shouldn't change, change? (a file untouched for months that changes; a package-owned file changed outside an update; a startup file; new code inside an existing Steam build)

**Goals:** all three answerable from the database, with growth bounded and stated. **Non-goals:** real-time file monitoring, sending anything anywhere, recording every scan of an unchanged file.

**Ensign's rules this touches:** fail loud (a history that couldn't be written must say so); hostile input (paths and signature names in history are attacker-chosen text); same-user tampering (malware running as the user can edit the history, as it can every record); no gap defaulting to clean (a missing history means "not recorded", never "never flagged").

## Findings

### Ensign before the history

1. **VERIFIED (code, 0.15.3):** `files` keeps one row per path, overwritten in place. Nothing records what a row held before.
2. **VERIFIED (code):** `findings` keeps a partial history for hits: each (file, engine, signature, content) has a first and last seen time and a state. Nothing for files that were never flagged.
3. **VERIFIED (code):** a file's status is written in three places: `scanner._upsert_file` (every scan result, and content changes found without a scan), `allowlist._settle` (every allow, unallow and folder allow), and `purge_missing` (records deleted).
4. **VERIFIED (code):** SQLite can give a deleted record's id to the next new file, so anything that outlives a purge can't be keyed by `files.id`.
5. **VERIFIED (code):** when a file changes, its row still holds the old size, mtime and ctime at the moment it's saved. A rule like "untouched for 9+ months, then changed" can be judged right then, without a history.

### Other tools

6. **VERIFIED (Wazuh docs):** Wazuh's file-integrity module keeps the current checksums and attributes of each monitored file in a local SQLite database, compares each scan against them, and reports changes to a manager. The history lives in the manager's alerts.
7. **VERIFIED (a Wazuh user's mailing-list report, unconfirmed by Wazuh):** a manager's FIM database can grow without bound when old entries aren't rotated. The failure to design against.
8. **VERIFIED (AIDE man page):** AIDE keeps no history: `--update` writes a new database, and `--compare` diffs two.
9. **VERIFIED (osquery docs):** osquery's `file_events` is an event stream a scheduled query drains; the events don't stay in osquery.
10. **VERIFIED (Microsoft docs):** Defender keeps a per-detection history (`Get-MpThreatDetection`) and purges it after a set number of days (`ScanPurgeItemsAfterDelay`). Detections only.

### Storage and churn

11. **VERIFIED (measured, SQLite 3.53.1):** a history row (time, event, a 32-byte hash, a short signature) with two indexes costs about 98 bytes; a million rows is about 100 MB.
12. **VERIFIED (a real desktop's database, read-only counts of stored change times):** on a large desktop with millions of files, over a hundred thousand files changed in a day and about half of all files within a month (largely files moved between drives). Recording every change would cost gigabytes a year.
13. **VERIFIED (code):** records are keyed by path, so a file moved to another drive is a new record plus a missing one.
14. **VERIFIED (SQLite docs):** a trigger can refuse updates and deletes on a table, but anything that can write the database file can drop the trigger.

## Riskiest claim, and the result

**Claim:** recording a row only when a file's state changes keeps growth small on a real machine.

**Would show it wrong:** a real database where tens of thousands of files change in a day.

**Result:** falsified (finding 12). "Only on change" can't be the whole rule: the history has to record only what matters, so its size follows what was found rather than what moved.

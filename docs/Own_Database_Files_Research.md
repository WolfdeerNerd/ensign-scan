# Ensign's own database files: research

December 2026. The fix shipped in 0.15.3. Design: `docs/Own_Database_Files_Design.md`.

## The question

A full scan stopped with SIGBUS (a bus error) in the thread that runs clamscan, inside SQLite's `sqlite3_step`. Another program was reading Ensign's database, read-only, during the scan. How did that crash the run, and what stops it for good?

Goal: Ensign never drops its own SQLite locks, whatever it's asked to scan. Non-goal: changing what other programs that read the database do. Rules this touches: fail loud (a file that can't be handled is an error with a reason), hostile input (a hardlink planted anywhere must not get through), no gap defaulting to clean.

## Findings

1. **VERIFIED (code, 0.15.2):** the scan walks `scan_targets` (by default the home folder), and only the config's `excludes` are left out. Ensign's data folder (`~/.local/share/ensign-scan`) is under home, so `system.db`, `system.db-wal` and `system.db-shm` were opened, read and closed by `open_for_scan` in the scanning process on every run.
2. **VERIFIED (SQLite docs, "How To Corrupt An SQLite Database File", section 2.2):** `close()` cancels every POSIX advisory lock the process holds on that file, for all its threads and descriptors, and SQLite can't tell. Their advice: never close an SQLite file while a connection to it is open, even from another thread.
3. **VERIFIED (SQLite docs):** SQLite 3.51.0 added defences for WAL databases used from more than one process, described as not a cure-all. The crash was seen with SQLite 3.55.0, so they don't cover this.
4. **VERIFIED (reproduced; SQLite 3.53.1, Python 3.13):** one process with a WAL database busy in a thread, a second process opening and closing the database repeatedly.
   - Without an open and close of the database files in the first process: it survives 150 rounds, 3 times out of 3.
   - With them: SIGBUS (exit 135), 3 times out of 3.
   - Also seen: the second process, taking itself for the last user, deleted `-shm` and `-wal` while the first still used them. That's a corruption risk, not only a crash.
5. **VERIFIED (a real core dump):** the crashing thread was in `memcpy` under `sqlite3_step`, with BUS_ADRERR; another thread was sleeping in SQLite's busy handler. That fits a read of the `-shm` mapping after the file was cut short under it.
6. **VERIFIED (code):** a scan takes Ensign's run lock before opening the database, so a second scan can't be what reopens it. The read-only commands (the lists, `triage`, `persistence`...) skip the lock by design and open the database, and so can any other program: WAL mode supports readers in other processes.
7. **VERIFIED (code):** every place Ensign opens SQLite: `db.py` (the main engine, the read-only engine, the protected writer), `protect.py`, `cli.py`, `diagnostics.py`, `migrate.py`, `uninstall.py`. Protected decisions use a rollback journal (`-journal`), not WAL.
8. **VERIFIED (code):** files are opened through `open_for_scan` (scanner, sweep, triage, reports, allowlist, evidence, Steam, sigmatch, uninstall), plus direct opens in `personal.py`, `persistence.py`, `acl.py` and `config.py`.
9. **VERIFIED (test):** a hardlink to `system.db` made anywhere is the same inode (the number the filesystem knows a file by), so opening and closing it drops the same locks. Matching by name isn't enough; it has to be by device and inode.
10. **VERIFIED (another process asking the kernel with `F_GETLK`; SQLite 3.53.1):** in WAL mode, a connection holds two shared locks the whole time it's open: byte 128 of `-shm`, and the database file at 1 GiB + 2. Closing `system.db` drops the second, and closing `-shm` drops the first. `-wal` has no locks of its own.
11. **VERIFIED (test, Linux 6.18):** closing an `O_PATH` descriptor (one that can be stat'ed but not read) doesn't drop POSIX locks, and reopening it through `/proc/self/fd/N` opens that same inode.

## Riskiest claim, and the test

Claim: opening, reading and closing the database files in a separate process doesn't drop the scanning process's locks, because POSIX locks belong to a process.

What would show it wrong: the stress test of finding 4 still crashing with the open and close moved into a helper process.

**Result (a throwaway prototype, deleted; SQLite 3.53.1, Python 3.13, x86_64):** in the scanning process, SIGBUS 3 times out of 3 (so the setup can show the crash); in a helper process, it survived 150 rounds 3 times out of 3; with no open and close, it survived 3 times out of 3. The claim holds.

Also learned: the helper can't simply pass back the open descriptor, since the scanner's later `close()` of it would drop the locks again. It has to make a copy and pass back only the copy, which is a different inode.

## Answered later

- The protect step's open in `acl.py` is safe: it disposes of its engine on the decisions file before setting the ACL.
- A real database can be several gigabytes, too big to copy into memory, so the copy goes to a file on disk (see the design).

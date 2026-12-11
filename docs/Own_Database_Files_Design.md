# Ensign's own database files: design

December 2026. Shipped in 0.15.3. Research: `docs/Own_Database_Files_Research.md`.

## Intent

Ensign never opens and closes, in its own process, a file it has open through SQLite. Such a file is still scanned: a helper process copies it and hands back only the copy.

**Goals:** no more SIGBUS or corruption from scanning Ensign's own database, its side files or a hardlink to them; full coverage kept; every failure visible.
**Non-goals:** changing other programs that read the database.

## Approaches considered

1. **Don't open the files; record them as not scanned.** Simple, but loses coverage. Not chosen.
2. **A helper process makes a copy (chosen).** Full coverage, more code.
3. **Exclude the whole data folder.** Loses the logs, reports and rules there, and misses hardlinks elsewhere. A workaround only.
4. **Pass the open descriptor back from a helper.** Doesn't work: the scanner's own later `close()` drops the locks again.
5. **Copy into memory (a sealed memfd).** The first version of this design. Replaced: a database of several gigabytes would take that much RAM.

## How it works

1. **Knowing the files.** `owndb.register(path)` is called at every SQLite open (engines, `sqlite3.connect`, `ATTACH`). A repo test fails if a function opens SQLite without it.
2. **Recognising one.** `fsutil.open_readable(path, nofollow=False)` opens the path with `O_PATH` (a descriptor that can be stat'ed but not read, and whose close keeps locks). `owndb.owned(st)` compares its device and inode with a fresh `stat` of each registered database and its `-wal`, `-shm` and `-journal` (side files come and go, so they're stated every time). This catches hardlinks, symlinks and any name.
3. **Routing.**
   - Not one of Ensign's: it's reopened through `/proc/self/fd/N`, which opens the very inode checked, so nothing can be swapped in between.
   - One of Ensign's own: `owndb.copy()` returns the copy's descriptor, with the original's stat (its owner, mode and inode).
   - Every outside-file open goes through it: `open_for_scan` (the scanner, sweep, Steam, triage, reports, sigmatch) and the hashes in `personal.py` and `persistence.py`.
4. **The helper** (`owncopy.py`) runs as `python -I -S`, started with `subprocess`, given the `O_PATH` descriptor and one end of a socket pair. It:
   - reopens the descriptor read-only through `/proc/self/fd`;
   - checks it's a regular file with the expected device and inode;
   - makes a nameless file (`O_TMPFILE`: no name, gone when its last descriptor closes, even after a crash) in the database's own folder, mode 0600;
   - copies with `copy_file_range` (a kernel copy, which shares blocks on btrfs and xfs), or by reading and writing when the kernel refuses it or Python has no `os.copy_file_range`;
   - sends the descriptor back (`SCM_RIGHTS`), or "error: reason".

   It uses the standard library only and parses nothing. A long copy is logged with how long it took.
5. **Naming.** The scanner records a copy under the original's path (`owndb.original_of`). A copy is recognised only while it has no name and the same ctime as when it was made, so a new file given a closed copy's inode number isn't taken for the database.
6. **"Changed while read" checks** (the sweep, triage's history read, sigmatch's hash check) use `fsutil.changed_since_open()`, which compares a copy with its own stat when it was made. The original keeps changing while the copy doesn't.

## How it fails (all loud)

- The helper can't start, dies or sends no copy; the inode changed between the check and the copy; no space; no `O_TMPFILE` support: an `OSError` with the reason, and the file is recorded as an error: "Ensign could not open this file (it's Ensign's own database, and it couldn't be copied to scan it: ...)".
- A database opened without being registered: the repo test, and the lock and crash tests below.

## Limits

- The copy needs as much free space in the data folder as the file, for the length of its scan, and a full copy's time on filesystems that don't share blocks (ext4).
- The verdict is for the copy taken at that moment. The size recorded is the original's when it was checked; if it grew meanwhile, the next run scans it again.

## Tests (`tests/owndb_test.py`)

1. Another process asks the kernel (`F_GETLK`) whether SQLite's two locks are still held after `open_for_scan` of the database, `-wal`, `-shm` and a hardlink. Before the fix: lost.
2. The copy has the database's bytes and a different inode.
3. The persistence and personal-check opens keep the locks too.
4. The failure paths raise with the reason.
5. Every SQLite open registers its file.
6. A busy run whose data folder is scanned 100 times while another process opens the database. Before the fix: SIGBUS, 3 times out of 3.
7. A real scan of the data folder records `system.db` by its name.
8. A sweep of a registered database reads the copy to the end.
9. A new file given a closed copy's inode number isn't named as the database.
10. With no `os.copy_file_range`, the copy reads and writes.

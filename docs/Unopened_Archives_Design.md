# Archives ClamAV says "OK" to without opening: design

Approved December 2026, and built as described, with the changes made while building (see below). Research, with how each claim was checked: [Unopened_Archives_Research.md](Unopened_Archives_Research.md).

## Intent

A file ClamAV couldn't look inside must never be recorded as clean. Today an encrypted archive or document, and any part of a split (multi-volume) RAR, ZIP or 7z archive, are recorded as clean even when they hold malware.

**Goals**
- Encrypted archives and documents are "not fully scanned", with why.
- Every part of a split archive that can be recognised from its own bytes is "not fully scanned", with why.
- A real detection in such a file is still reported as infected, and allowing it as a false positive can't hide the part that wasn't scanned.

**Non-goals**
- Opening encrypted files. Ensign has no password and won't ask for one.
- Scanning a volume set as one archive. That's a possible later feature (open question 4 in the research).

## What the prototype showed

The riskiest claim was that Ensign can tell a RAR volume from its first bytes, for both RAR formats. If it were wrong, the only way to catch volumes would be ClamAV's debug log, which Ensign only reads with `--clamscan-debug`.

Under the conditions above (ClamAV 1.5.4; RAR 5 sets from RAR 7.00 and from the `rarfile` project, RAR 3 sets from `rarfile`), it held. The volume flag sits in the first header of every part, in both formats, and was clear in every non-volume archive tested. The prototype has been deleted.

## The design

1. **Pass `--alert-encrypted` to `clamscan`.** Its `Heuristics.Encrypted.*` alerts are treated like the limits alerts already are: never as a threat. With no real match, the file is **not fully scanned**: "encrypted: ClamAV couldn't look inside it (Heuristics.Encrypted.Zip)".

2. **A result keeps what wasn't scanned, even next to a detection.** Today a limits alert next to a real match is dropped. Instead, the outcome carries a "partly scanned" reason alongside the threats. It stays **infected**. If every match in it is allowed, it becomes **not fully scanned**, not "allowed". This also closes the existing hole for limits alerts.

3. **RAR volumes, wherever the archive starts.** Ensign already reads every byte of a file once, to hash it (`fsutil.sha256_fd`). During that read, it also looks for the RAR signature (`Rar!` then `1A 07`) anywhere in the file, chunk by chunk, keeping the last 63 bytes of each chunk so a signature cut by a chunk boundary is still found. After each signature, the main header is read from the next 64 bytes:
   - RAR 5: the archive flags, read as variable-length numbers within those 64 bytes;
   - RAR 3/4: the main header's flags.

   This covers an ordinary RAR part (signature at the start) and the first part of a self-extracting set (a program with the archive inside it; the prototype found it 248,952 bytes in, the only signature in the file). With the volume flag set and nothing found, the file is **not fully scanned**: "part of a split (multi-volume) RAR archive: ClamAV scans each part on its own, so a file that runs across parts can't be unpacked". A match found in a part is still reported as infected, with the same note kept as in step 2.

   The search runs on every file, not only programs: a RAR can be appended to any file. Planted signatures can only make a file "not fully scanned", never clean, and the real archive can't hide its signature, since unpacking it depends on finding it.

4. **Split ZIP and 7z sets, from their own bytes.** The same check marks as **not fully scanned**:
   - a file starting with the split-ZIP marker `PK 07 08` (the first part);
   - a ZIP whose end record, found in its last 65,557 bytes, gives a disk number other than 0 (the last part);
   - a 7z whose header says its index ends past the end of the file (the first piece; also a 7z that's simply cut short).

   The reason: "part of a split archive: ClamAV scans each part on its own". The ZIP end record and the 7z header are read from the same open file, with fixed-size fields only.

5. **Middle parts, by name.** Parts with no structure of their own are marked from their names alone: `.z01` to `.z99` (split ZIP), `.r00` to `.r99` (old RAR naming), and a three-digit number after `.7z`, `.zip` or `.rar` (`name.7z.002`). The reason says it's the name: "named like a part of a split archive (.7z.002): ClamAV scans each part on its own". Anyone can choose a file's name, so this is only ever used to mark a file for a look, never to clear one. A bare `.001` with no archive name before it isn't included (many other things use it).

6. **The debug log too.** `RAR: Error extracting file` and `Volume open error` are added to `--clamscan-debug`'s list of signs that ClamAV stopped short. That also catches damaged RARs.

## How it fails

- **A RAR header can't be read** after a signature at the start of the file (as designed; see "Changed while building" for headers that say "part"): no main header there, or a variable-length number that doesn't finish. Then the file is **not fully scanned**: "couldn't read the header of a RAR archive in it". This is never "not a volume". (A RAR 5 archive whose file list is encrypted has an encryption header there instead; the encryption alert, step 1, covers it, so that one case isn't marked twice.)
- **The hash read fails part-way:** that's already an error today ("Ensign could not read this file"), so the search never answers for a file it didn't finish.
- **A RAR 5 file list is encrypted:** the encryption alert (step 1) reports it.
- **`clamscan` doesn't know `--alert-encrypted`** (an old ClamAV): it stops with an error, so every file is an error, loudly. Which versions have the option hasn't been checked.

## Limits, stated

- Every part of a volume set is "not fully scanned", even when all the files inside it fit in that one part (research, open question 1). That errs toward having a look.
- A middle part renamed to something else isn't recognised: nothing in it says what it is.
- A bare `.001`, `.002`, ... name isn't marked.
- A RAR header that says "part" but doesn't check out marks the file not fully scanned (see "Changed while building").
- Encrypted formats not tested here are only as good as ClamAV's alert for them.

## Still unverified

- The older binary Office formats (.doc, .xls, .ppt) with a password, and other encrypted formats not made here.
- A Windows self-extracting first part (only a Linux one could be made here); the search doesn't depend on the program's format.
- Older ClamAV versions and `--alert-encrypted`.

## Tests (each written to fail first)

- `clamd` verdict tests: an encrypted alert alone gives not fully scanned; an encrypted alert next to a match gives infected and keeps the reason; the same for a limits alert next to a match.
- Allowances: allowing every match in a partly scanned file gives not fully scanned, never allowed.
- `filekind` tests: RAR 5 and RAR 3 volumes, a plain RAR, a truncated header, a variable-length number that never ends; a split ZIP's first and last parts and a whole ZIP; a cut-short and a whole 7z; a RAR signature across a chunk boundary, planted signatures with no valid header after them, and a RAR after a program; the names. The headers are built in the test, so no archives are committed.
- With the real `clamscan`, under the real sandbox: a small encrypted ZIP holding a harmless text file (`tests/data/encrypted.zip`, committed like `marker.rar`, since Python's `zipfile` can't encrypt) comes back not fully scanned.
- The full suite as an ordinary user.

## Changed while building

- **Which RAR headers are checked, and how much is read.** After each signature, the header's type and flags are read first. A header that isn't a main header, or doesn't say "part", can't make the file a part and is left alone, unchecked: it may be a constant in a program, or planted. One that says "part" is read whole from the file, however long it says it is (a comment can make an old archive's header long; so can filler), and its checksum is checked. It matches: a part. It doesn't, or the header runs off the end of the file: the file may still be a part, so it's not fully scanned, wherever in the file the header is. The first such header decides, so a file full of planted ones costs one read. (The first build read only 64 bytes, and skipped a longer header in the middle of a file: a self-extracting first part with a padded header would have been missed. Found in review.) Run over about 61,000 files (programs, libraries, data files, and the test archives), the check marked only the real parts.
- **ZIP's end record** is the last "PK 05 06" whose comment length runs exactly to the end of the file, as ZIP tools find it. One planted in the comment that also ends the file is taken, as those tools would take it: it can only mark the file, never clear it.

## Order of PRs

1. These two docs, and step 2 (keeping the partly-scanned reason; also fixes limits alerts plus allowances).
2. Step 1: `--alert-encrypted`.
3. Step 3: RAR volumes, including the search during the hash read.
4. Step 4: split ZIP and 7z sets.
5. Step 5: middle parts by name.
6. Step 6: the debug-log markers.

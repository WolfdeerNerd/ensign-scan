# Archives ClamAV says "OK" to without opening: research

Tested December 2026. ClamAV 1.5.4 with its RAR library (libclamunrar 12), on Ubuntu 24.04; test files made with RAR 7.00, 7-Zip 23.01, Zip 3.0, qpdf 11.9.0 and msoffcrypto-tool. Every test file was made for these tests; the "malware" inside is the EICAR test string, matched by the test signatures CI uses (`Ensign.Test.EICAR`, a hash, and `Ensign.Test.EICAR-Body`, its text anywhere in a file).

Tags: **VERIFIED** (how it was checked is given), **UNVERIFIED** (not checked yet), **CONTRADICTED** (a check said otherwise).

## The question

Ensign records a file as clean when `clamscan` answers "OK". Are there files `clamscan` answers "OK" for without having looked at what's inside them? Two kinds turned up while fixing RAR scanning: encrypted archives and documents, and the parts of split (multi-volume) archives.

## Encrypted archives and documents

- **VERIFIED (ran clamscan):** with Ensign's current options (`--allmatch --alert-exceeds-max`), `clamscan` answers "OK" for an encrypted archive or document it can't open. That covers a RAR with its contents encrypted, a RAR with its file list encrypted too, a ZIP (old ZipCrypto and AES), a 7z (contents only, or the file list too), a PDF with a password, and an encrypted Word document. One of the PDFs held the EICAR string and still got "OK".
- **VERIFIED (`clamscan --help`, ran it):** `--alert-encrypted` (both of these together), `--alert-encrypted-archive` and `--alert-encrypted-doc` make `clamscan` report such files as a match instead, named for the format. Seen: `Heuristics.Encrypted.RAR`, `.Zip`, `.7Zip`, `.PDF` and `.OLE2` (the Word document).
- **VERIFIED (ran clamscan):** the alert comes in addition to other matches, not in place of them. A RAR and a ZIP each holding one plain file (EICAR) and one encrypted file got both the EICAR matches and `Heuristics.Encrypted.*`.
- **VERIFIED (ran clamscan):** an encrypted ZIP inside a plain ZIP is reported too, and so is a file handed over on stdin (the way Ensign hands files to `clamscan` under `sudo`).
- **VERIFIED (ran clamscan over every test file, about 60, with and without `--alert-encrypted`):** the only differences were the new `Heuristics.Encrypted.*` lines on encrypted files. No other result changed, and nothing unencrypted was flagged.
- **VERIFIED (ran clamscan; PDFs made with qpdf 11.9.0 from a valid one holding EICAR in its page):** a PDF encrypted with an empty user password (anyone can open it; only editing is restricted) is decrypted by ClamAV itself, and EICAR was found inside it with 256-bit AES, 128-bit AES and 128-bit RC4. `--alert-encrypted` adds no alert for these. The same PDF with a user password got "OK" by default and `Heuristics.Encrypted.PDF` with the option.
- **VERIFIED (ran clamscan; made with openpyxl, python-pptx and msoffcrypto-tool):** encrypted Excel (.xlsx) and PowerPoint (.pptx) files get `Heuristics.Encrypted.OLE2`, as the Word document did (an encrypted modern Office file is wrapped in the older OLE2 container). The same files unencrypted got "OK".
- **UNVERIFIED:** the older binary Office formats (.doc, .xls, .ppt) with a password, encrypted ARJ, and other formats ClamAV knows. Not made.

## Split (multi-volume) archives

A multi-volume ("split") RAR is one archive cut into parts (`name.part1.rar`, `name.part2.rar`, ... or the older `name.rar`, `name.r00`, ...). A file inside can start in one part and end in another.

- **VERIFIED (ran clamscan):** handed one part at a time, the way Ensign hands every file over, `clamscan` answers "OK" for **every** part, including the first, when the EICAR file inside runs across parts. That was tested on RAR 5 parts made for this, and on RAR 3 parts from the `rarfile` Python project's test files.
- **VERIFIED (ran clamscan):** given the first part **by its path**, `clamscan` found EICAR. Its RAR library opened the other parts by their names in the same folder. Ensign never scans by path (the file is opened once, then scanned from that copy, so it can't be swapped between checks), so this doesn't apply to Ensign.
- **VERIFIED (ran clamscan with `--debug`):** the debug log says `Volume open error` and `RAR: Error extracting file: ...`. ClamAV's own summary line for the file is still "No viruses detected", which is why Ensign's `--clamscan-debug` check (`cut_short_reasons`) doesn't catch it today.
- **VERIFIED (ran `--alert-encrypted`):** it doesn't apply. The parts aren't encrypted, and no `clamscan` option turned up that reports a part it couldn't finish.
- **VERIFIED (prototype, deleted):** every part says it's a part, in the archive's first header:
  - In RAR 5 the file starts with `Rar!` and the bytes `1A 07 01 00`, then the main archive header. Its "archive flags" (a variable-length number) have bit `0x0001` set for a volume. Checked on 3-part sets from RAR 7.00 and from `rarfile`'s RAR 5 test files; a plain RAR 5 archive had it clear.
  - In RAR 3 and 4 the file starts with `Rar!` and `1A 07 00`, then a 7-byte main header (type `0x73`). Its flags have bit `0x0001` set for a volume (and `0x0100` on the first part). Checked on `rarfile`'s `rar3-vols.part1.rar`/`.part2.rar` and `rar3-old.rar`/`.r00`/`.r01`; a plain and a solid RAR 3 archive had it clear.
- **VERIFIED (prototype):** a RAR 5 archive with its file list encrypted starts with an encryption header in place of the main header, so the volume flag can't be read. `--alert-encrypted` reports those files anyway.
- **VERIFIED (ran clamscan; RAR 7.00, Zip 3.0, 7-Zip 23.01; one 5.5 MB text file with EICAR in the middle, split into 1 MiB parts):** every part of a self-extracting RAR set, a split ZIP set and a split 7z set got "OK", one part at a time.
- **Self-extracting RAR sets** (VERIFIED, prototype): parts 2 onward are ordinary RAR volumes, with the volume flag. The first part is a program with the archive after it. Linux's RAR made a Linux program (ELF), and ClamAV's debug log showed it didn't recognise a RAR inside it at all. **UNVERIFIED:** a Windows self-extracting first part (a Windows program, "MZ"); this RAR can't make one.
- **Split ZIP sets** (VERIFIED, prototype): the first part (`.z01`) starts with the split-archive marker `PK 07 08`. The last part (`.zip`) ends with the archive's end record, whose "number of this disk" isn't 0 (it was 3 for a 4-part set). The parts in between (`.z02`, ...) are compressed data with no structure: nothing in them says what they are.
- **Split 7z sets** (VERIFIED, prototype): 7-Zip cuts one archive into raw pieces. The first piece (`.7z.001`) starts with a normal 7z header, which gives where the archive's index ends: past the end of the piece (4,157,593 bytes into a 1,048,576-byte file). A whole 7z checked the same way ended exactly at its size. The other pieces have no structure.
- **VERIFIED (debug log):** for the split ZIP's first part and the 7z's first piece, ClamAV's debug log shows only generic errors ("Unspecified error", "cli_7unz: error 6").

## Already in Ensign, found while checking

- **VERIFIED (read the code):** when `clamscan` reports a real match **and** a limits alert (`Heuristics.Limits.Exceeded.*`) for the same file, `_clamscan_verdict` (clamd.py) keeps the match and drops the alert. If you then allow that match as a false positive, the file is recorded as "allowed" (scanner.py, the allowances check in `_finish`), and the part ClamAV skipped is no longer mentioned anywhere. An encrypted-file alert would fall into the same hole.

## Open questions

1. Should a multi-volume part be "not fully scanned" even when every file inside it lies wholly within that part? Ensign can't tell without reading the whole archive's file list (more parsing of a file that may be hostile).
2. Decided: parts with no structure are marked by name (`.z02`, `.7z.002`, `.r00`), since that only ever errs toward "needs a look".
3. Decided: Ensign looks for a RAR inside any file, which finds a self-extracting first part. **VERIFIED (prototype):** in the Linux self-extracting first part, the RAR signature appeared once, 248,952 bytes in, and the main header after it had the volume flag set; in a single self-extracting archive (not split) the flag was clear.
4. Should Ensign scan a whole volume set together later, from copies with matching names in one folder? That would let ClamAV unpack files that cross parts. It's a feature, not a fix.

# ClamAV Engine Diagnostics: what an "OK" does and doesn't mean

**Tested:** 2 December 2026, ClamAV **1.5.5** (built from the `clamav-1.5.5` tag, commit `fef3d62`), Ubuntu 24.04 x86-64.
**Also run on:** Arch Linux, packaged ClamAV **1.5.4**, the same day (Arch hadn't shipped 1.5.5 yet): 135 predictions, 0 falsified, 0 inconclusive. That includes the final cache test (6 of 6, 0 of 4, 0 of 4), which took several tries: the two load-based versions never made a scan time out on the faster Arch machine, and the first freeze-based version hung under sudo's `use_pty` (section 4). Skipped on Arch: the `arj` test (not installed) and the two full-temp-dir tests (no tmpfs mounted).
**Rerun on Arch:** 10 December 2026, packaged ClamAV **1.5.5** (`clamav 1.5.5-1`), with the same kit and the same tests skipped: 135 predictions, 0 falsified, 0 inconclusive, the cache test included (6 of 6, 0 of 4, 0 of 4). Nothing in this document changes for Arch's 1.5.5.
**Signatures:** planted test signatures only, built around a random marker string. No official database was loaded, so every hit comes from the code path under test.
**Front ends:** `clamscan`, and `clamd` over `FILDES` (the descriptor passing Ensign used before 0.12.1; since 0.12.1 every file goes to `clamscan`), plus `INSTREAM` where noted.

## How the results were produced

- **Predictions first.** Every test writes down its expected result before it runs: `OK`, a named `FOUND`, or an `ERROR`.
- **Marker hidden.** Every sample is checked to make sure the marker's raw bytes don't appear in it, unless the test is about raw bytes. A hit can then only come from the unpacker, normaliser or parser being tested.
- **Run 1, exploratory:** 198 records, 30 predictions falsified. All 30 are listed in `results/run1_exploratory.jsonl`. Each one was traced either to a real ClamAV behaviour (reported below) or to a faulty sample, which was fixed.
- **Run 2:** every test consolidated into `run_all.sh` and rerun from scratch. 139 predictions, 0 falsified. F3 was added to the suite afterwards and the F group was rerun: 0 falsified. The results file ends with 147 predictions, 0 falsified.
- **Source checks:** claims tagged *source only* were read in the 1.5.5 source and not run.

**What "silent" means here:** ClamAV answers plain `OK` with `AlertExceedsMax`, `AlertEncrypted` and `AlertBrokenExecutables` all switched on.

---

## Summary

1. **`FOUND` can be trusted, and `ERROR` is honest.** No test gave a false `FOUND`. Every `ERROR` meant the file really wasn't scanned.
2. **`OK` means only that no signature matched in the parts ClamAV looked at.** Seven configurable limits, two hard-coded caps and 14 tested format cases cut that view short and still answer `OK`.
3. **The limits that do report work the same on clamscan and clamd**, provided `AlertExceedsMax yes` is set.
4. **ZIP64 is not supported at all.** A zip member whose local header uses ZIP64 fields is skipped silently. Info-ZIP writes these for piped input (`cat x | zip out.zip -`) and with `-fz`.
5. **A scan that times out can be cached as clean.** With `AlertExceedsMax` off, clamd then returns that cached `OK` for the same content until it reloads. This happened in 6 of 6 trials with the deterministic test, and in most but not all trials with the earlier load-based tests.

---

## 1. Limits that are reported

These are reported only when `AlertExceedsMax` (and `AlertEncrypted` / `AlertBrokenExecutables`, where named) is on. Without those settings, every row in this table is a silent `OK` too.

| Limit | Default | Reported as | Lifting it | Test |
|---|---|---|---|---|
| MaxFileSize | 100M | `Heuristics.Limits.Exceeded.MaxFileSize` | `0` = unlimited, up to the 2 GiB ceiling | A1 |
| MaxScanSize | 400M | `…Exceeded.MaxScanSize` | `0` = unlimited | A2 |
| MaxFiles | 10000 | `…Exceeded.MaxFiles` | `0` = unlimited | A3 |
| MaxRecursion | 17 | `…Exceeded.MaxRecursion` | 1–100 only. `0` and `101` make clamscan exit with code 2. Nesting past 100 is still reported | A4, A4b |
| MaxScanTime | 120000 ms | `…Exceeded.MaxScanTime` | `0` = off | A5 |
| Per-file ceiling | 2 GiB | `…Exceeded.MaxFileSize`. A file of 2 GiB − 16 bytes scanned fine | Can't be lifted | A13, A13u |
| StreamMaxLength (INSTREAM only) | 100M | `INSTREAM size limit exceeded. ERROR` | — | E2 |
| Temp dir missing / full | — | `Can't create temporary file ERROR` / `Can't write to file ERROR` (clamscan and clamd) | — | C4 |
| Encrypted zip / 7z | — | `Heuristics.Encrypted.Zip` / `.7Zip`, only with AlertEncrypted. Covers ZipCrypto, AES and 7z with or without encrypted headers | — | C2 |
| Broken PE (headers only) | — | `Heuristics.Broken.Executable`, only with AlertBrokenExecutables | — | H1 |

## 2. Silent limits

All of these give `OK` with every alert on. They were tested on clamscan, and the configurable ones also on clamd over FILDES.

| Limit | Default | What's skipped | Liftable? | Debug line | Test |
|---|---|---|---|---|---|
| MaxHTMLNormalize | 40M | All HTML normalisation, so HTML-target (type 3) signatures miss | `0` = unlimited | `exiting (file larger than MaxHTMLNormalize)` | A6 |
| MaxHTMLNoTags | 8M | The no-tags form. The check compares the original file size, despite its message saying "normalized size" | `0` = unlimited | `skipping notags` | A7 |
| MaxScriptNormalize | 20M | Text/script normalisation, so ASCII-target (type 7) signatures miss | `0` = unlimited | `exiting (file larger than MaxScriptSize)` | A8 |
| MaxEmbeddedPE | 40M | An embedded program with more than 40M of data after it isn't parsed as a program | `0` = unlimited | `MaxEmbeddedPE exceeded` | A9 |
| PCREMatchLimit / PCRERecMatchLimit | 100000 / 2000 | A regex hitting the limit counts as "no match". In the test it was missed at 16 characters and found at 15 | No (see below) | `match limit exceeded` | A12, A12m |
| PCREMaxFileSize | 100M | Regex sub-signatures skipped on bigger files. Lifting it makes ClamAV load the **whole file into memory** (source: `matcher.c`) | `0` = unlimited (memory cost) | `pcre max filesize … exceeded` | A12b |
| Embedded objects per type (hard-coded `MAX_EMBEDDED_OBJ` 10) | 10 | The 11th embedded archive of the same type isn't unpacked. Zip-SFX and program-in-program are counted against MaxFiles instead | **No.** `--max-files=0` doesn't change it | `Reached MAX_EMBEDDED_OBJ limit of 10` | B2 |
| PDF objects (hard-coded `MAX_PDF_OBJECTS`) | 65536 | Streams after object 65,536 aren't decoded | **No** | `reached object maximum` | B3 |

**The PCRE match limit can't be fully lifted.** At the highest accepted values (2,147,483,647 for both limits), the test input matched at 28 characters (8 s) and was lost at 30 characters (52 s, `OK`). The limit counts calls, not seconds, so the cut-off is the same on any machine. Any regex signature with a nested quantifier can be beaten this way.

## 3. Format gaps

These aren't limits. ClamAV can't or doesn't unpack the content, and answers `OK`.

| Case | Result | Debug trace | Test |
|---|---|---|---|
| Zip member with ZIP64 local header (Info-ZIP `-fz`, Info-ZIP from stdin, Python `force_zip64`) | `OK` on clamscan and clamd. `unzip.c` has no ZIP64 code. Other members of the same zip are still scanned. Zips with over 65,535 entries are fine | `local header - stream out of file` (a generic parse error) | F1, F2, F3, F4 |
| Zip methods LZMA (14), PPMd (98) | `OK`. Supported: stored, deflate, Deflate64, bzip2, implode | `unsupported method (14)` | C1 |
| 7z coders BZip2, Deflate | `OK`. LZMA2, PPMd and BCJ2 work | `cli_7unz: unsupported` | C1 |
| Standalone `.lzma`, `.zst`, `.lz` (lzip), `.br`, and `.tar.zst` | `OK`. gzip, bzip2 and xz (also as tar) work | **None.** These are simply unknown types | C1 |
| 7z with its end headers cut | `OK` | `cli_7unz: error 6` | C3 |
| Archive appended to a ZIP or TAR (not a member) | `OK`. Embedded-file detection is switched off for ZIP, TAR, GZ, old CPIO, OOXML and TNEF (`scanners.c`). The same archive appended to an unknown-type file is found | **None** | B1, B1t, B1c |
| Archive inside a disk-image partition | Only types detectable anywhere in a file (zip, 7z, rar, cab, arj SFX) are unpacked, by the image-level scan. Types recognised only at offset 0 (gzip, bzip2, xz…) are never unpacked. The only partition filesystem parsed is HFS+ | — | A11g, A11z |
| LZ4, WIM | Not testable this way: both leave the marker's bytes visible | — | — |

Also tested and fine: CAB (MSZIP), ARJ, base64 MIME mail, a zip with no end-of-central-directory, a truncated gzip, and a corrupt first member followed by a good one (C1, C3).

## 4. The clean cache

Method: each trial measures how long a fresh clamd takes to scan the sample and sets MaxScanTime to 1.2× that. It then freezes clamd with SIGSTOP shortly after the scan starts, for longer than the limit, and resumes it with SIGCONT. The resumed scan hits the time limit at its next check, on any machine. A trial where the scan still doesn't time out is skipped. The same clamd then rescans the file, unfrozen.

| Setting | Claim | Observed (Ubuntu 1.5.5, and Arch 1.5.4 and 1.5.5) | Test |
|---|---|---|---|
| AlertExceedsMax off | A timed-out scan *can* be cached as clean | Cached `OK` (returned in 0.0 s) in **6 of 6** trials, on both machines | D1 |
| AlertExceedsMax on | Never cached | 0 of 4. Each timed-out scan reported `Heuristics.Limits.Exceeded.MaxScanTime`, and each rescan found the marker | D1 |
| AlertExceedsMax off, DisableCache yes | Never cached | 0 of 4 | D1 |

Earlier versions used CPU load to cause the timeout. The first (runs 1 and 2: a fixed 2.5 s limit and eight busy processes) never timed out on the faster Arch machine, so its Arch result tested nothing. The second sized itself to the machine and was cached in 4 of 6 and 5 of 6 trials on Ubuntu, but still never timed out on Arch (recorded as inconclusive). Both are superseded by the freeze method.

From the source: `CL_ETIMEOUT` is listed under the comment "Reasons to halt the scan but report a successful scan". A failed bytecode run, including one that times out, is logged as a warning and then returned as success. Neither marks the result as uncacheable (*source only for bytecode*).

With AlertExceedsMax on, the reported limits don't get cached, because the answer is a detection. The silent limits in section 2 give the same answer whether or not the cache is used. The bytecode timeout is the case that is both time-dependent and silent.

Side effect: within one archive, the cache also skips members it has already seen. In the test, a zip with identical members scanned in about 1.2–2 s with the cache and about 2.8 s without it.

## 5. Output and protocol quirks

- **clamscan prints two lines for one file when a top-level file exceeds a limit:** `… Heuristics.Limits.Exceeded.MaxFileSize FOUND` followed by `… Virus(es) detected ERROR`, with **exit code 2**, not 1. clamd sends only the FOUND line. (A1, A13)
- **A real detection outranks a limit alert.** In an archive holding both an oversized member and a planted match, clamd reports only the planted name, in either member order. The reply never says a limit was also hit. (E1)
- **MaxZipTypeRcg has no effect in 1.5.5.** Embedded detection is always off for ZIP, so a program appended to a zip isn't parsed at any size or setting. (A10)
- **MaxPartitions doesn't hide raw-signature matches.** A raw marker in partition 55 of 60 was found at the default limit of 50, because the whole-image raw scan covers every byte. It held on Arch's 1.5.4 and 1.5.5 too, which contradicts an earlier informal 1.5.4 test. (A11r)
- **`0` means "unlimited" for size options** (tested on max-filesize, max-scansize, max-htmlnormalize, max-htmlnotags, max-scriptnormalize, max-embeddedpe and pcre-max-filesize) and for max-files. `--max-recursion=0` is refused, and `--pcre-match-limit=0` turns regex signatures off.
- **clamscan's own `--help` says it:** files over `--max-filesize` or `--max-scantime` "will be skipped and assumed clean".

## 6. Source only (not run)

| Item | Value | Behaviour in source |
|---|---|---|
| MaxIconsPE | 100 | Icons past the limit aren't checked; silent |
| MaxRecHWP3 | 16 | Returns `CL_EMAXREC`; whether that surfaces is untested |
| VBA records (`MAX_VBA_COUNT`, hard-coded) | 1000 | More records: the project is treated as having no macros |
| PDF object recursion (hard-coded) | 25 | Parsing stops deeper |
| HFS+ nodes (hard-coded) | 1000 | Catalog nodes past it aren't read |
| MS-XML recursion (hard-coded) | 20 | Parsing stops deeper |
| Overlapping zip entries (hard-coded) | 5 | Reported as `Heuristics.Zip.OverlappingFiles` only if heuristic alerts are on |
| BytecodeTimeout | 10000 ms | A timed-out bytecode signature counts as no match, logged as a warning |
| 1.5.5's new bounds (InstallShield, OLE2, XAR, UPX) | — | Mostly call the existing time and size checks (reported with AlertExceedsMax). Malformed-input exits stay silent, like other parse errors |
| Defaults settled | — | `CLI_MAX_MAXRECLEVEL` = 100; PCRE defaults are 100000 / 2000 (`default.h`) |

## 7. Earlier claims, checked

| Claim | Status |
|---|---|
| PCRE limit hits are silent despite the documentation | **Confirmed** (A12, A12m) |
| MaxRecursion ceiling is 100 | **Confirmed** (A4, A4b, source) |
| Encrypted archives are `OK` unless AlertEncrypted is on | **Confirmed** (C2) |
| 2 GiB ceiling, reported with AlertExceedsMax | **Confirmed** (A13) |
| Limit hits can be cached as clean | **Narrowed:** confirmed for timeouts with alerts off (D1). With AlertExceedsMax on, the reported limits are not cached |
| Parser errors become `OK` | **Confirmed** for ZIP64, unsupported methods and truncated 7z |
| MaxPartitions hides a planted signature (earlier informal 1.5.4 test) | **Falsified** for raw signatures, on 1.5.5 and on Arch's 1.5.4 and 1.5.5 (A11r) |
| Detection rates, third-party feeds, RAR, bytecode | **Not tested.** No RAR creator or bytecode compiler here, and detection rates need real malware |

## 8. What the results imply (facts only; design choices are separate)

- **Setting a cut-off doesn't fix the silent limits** in section 2. The configurable ones can be raised, but PCRE has a ceiling an attacker can always beat, and the hard-coded caps can't be changed at all.
- **The format gaps need a check outside ClamAV.** Something must recognise a ZIP64 local header, an unsupported zip/7z method, a zstd/lzip/brotli/lzma file, or data after a zip's or tar's end, and mark the file "not fully scanned".
- **`--debug` catches every silent limit and cap, but not every format gap.** Each silent limit and cap in section 2 leaves a distinct debug line. Searching for those lines can only add a "not fully scanned" flag, never remove one, so file names an attacker controls can't hide a hit. It finds nothing for unknown formats or polyglots.
- **`DisableCache yes` closes the timeout-to-cache path completely.** With AlertExceedsMax on, the only uncovered cached path left is bytecode timeouts (source only).

---

## Reproducing

The kits are in [`experiments/clamav-diagnostics/`](../experiments/clamav-diagnostics/):

- `clamav-diag-kit-2026-12-02.tar.gz`: the first kit, as run on Ubuntu with ClamAV 1.5.5 built into `/opt/clamav155`.
- `clamav-diag-kit-2026-12-02-arch.tar.gz`: the kit as run on Arch, with ClamAV at `/usr/bin` and every fix from that run. It is the one to use.

Kit contents: `harness.py`, `gen.py`, `run_cases.py`, `tests_a.py`, `tests_more.py`, `test_cache.py`, `summarize.py`, `run_all.sh`, `pe/p.c`, `pe/host.c`. Requirements are listed in `run_all.sh`. Each kit makes its own random marker on first run. Results go to `results/results.jsonl`, one JSON record per check, with the engine version and a UTC timestamp. `summarize.py` lists every falsified or inconclusive prediction. The `results/` folder in each kit holds the Ubuntu runs.

# Large Files Research

Notes from a set of experiments on files ClamAV can't scan. Two pieces are now part of Ensign: the YARA pass for the signatures the sweep misses (Experiment 1), and the check of ClamAV's whole-file hash signatures (the last section). The archive walker isn't. The numbers come from one desktop machine and its files, so treat them as a single data point.

The scripts are in [`experiments/large-files/`](../experiments/large-files/).

## The problem

ClamAV can't scan a file over about 2 GiB with any tool or setting. Ensign marks those files **not fully scanned**. The sweep (`--sweep`) reads them in overlapping slices and finds malware bytes sitting in the raw file, but it can't see inside compressed content, and it can't apply whole-file checks.

The question for these experiments: how close to a real verdict can Ensign get on such files, while staying local and never calling a file clean without a real scan?

## Summary

| Experiment | Result | Verdict |
|---|---|---|
| Convert ClamAV's `.ndb` signatures to YARA rules | Accurate, and as fast as the sweep, while covering far fewer signatures | Not worth adopting as a replacement; adopted later for the sweep's blind spots only (see below) |
| Census of how big files store their contents | About a quarter stored raw, a tenth openable, the rest opaque or mixed | Shows where effort pays off |
| Archive walker for zip and tar | Every member of four real archives was looked at, almost all with ClamAV's full check | Works; candidate for Ensign |

## Experiment 1: ClamAV signatures as YARA rules

**Idea.** Translate ClamAV's body signatures (`.ndb`) into YARA rules and let yara-x scan the whole file in one pass, with no slicing.

**What was measured**

- 93,018 of 101,910 `.ndb` signatures converted. The rest need content ClamAV normalises first (HTML, text, mail), or were too weak to match safely.
- Accuracy against `clamscan`: 2,000 of 2,000 generated test files agreed on current signatures, and 19,999 of 20,000 on an older set. The one difference came from ClamAV typing a file as text and matching a normalised copy.
- False hits: none across 380 GiB in 67 large files, and none across 170 Windows executables.
- Speed: about 260 MB/s per CPU core on compressed data, about 187 MB/s on database-like data. One 87 GiB file scanned in a single pass.

**Why it was not adopted**

- On the same 9.4 GiB of files, the sweep took about 45 s and the converted rules took 43 s. The sweep applies everything clamd has loaded. The converted rules cover only `.ndb`, which is the small part of the database next to roughly 290,000 logical signatures and about 8 million hash signatures.
- Its two real advantages are narrow: signatures tied to a file offset or to the end of the file, which slicing breaks, and patterns longer than the sweep's overlap.
- It shares the sweep's main blind spot: compressed content.

**Later adopted, narrowly.** Ensign now uses the translation for exactly the signatures the sweep misses: those tied to a position, and patterns that can stretch past the slice overlap. Everything else stays with the slices. The rules are rebuilt from ClamAV's databases whenever freshclam changes them (`ensign_scan/bigrules.py`, and Large files in the README).

**Worth keeping from it**

- yara-x handles very large files in one pass, which matters for the planned YARA stage.
- A compiled rule cache on disk holds raw signature bytes, so ClamAV flags the cache file as infected. Rules should be kept as source text and compiled in memory. The script did cache at first and no longer does.
- Signatures tied to a file offset are a known blind spot of the sweep.

## Experiment 2: what is inside files over 2 GiB

**Idea.** Sample each large file and sort it by how its contents are stored, since that decides what any raw-byte check can see.

| Stored as | Meaning | Share by size |
|---|---|---|
| Raw | Contents sit uncompressed. A raw-byte check sees them. | 27% |
| Openable | Packed with a common method (zlib, zstd, zip). Could be unpacked. | 11% |
| Mixed | Part raw, part random-looking. | 16% |
| Opaque | Random-looking with nothing recognisable: encrypted, a game's own compression, or video and audio. | 46% |

That is 65 files and about 373 GiB in a home folder, mostly game data. A second drive held four standard archives (93 GiB) and eight raw project files.

**What follows from it**

- For raw files, a sweep that finds nothing carries real weight.
- Standard archives are the one case where a full verdict on the contents is reachable.
- Opaque files can't be examined by content at all.

## Experiment 3: the archive walker

**Idea.** Open a zip or tar that ClamAV can't scan whole, and hand ClamAV each member as an ordinary file. Each member then gets the full check: all signature types, and ClamAV's own unpacking of anything nested.

**How it works**

- A member is unpacked into memory and passed to ClamAV as an open file. Nothing is written to disk.
- Members under clamd's limit go to clamd. Larger ones, up to about 2 GiB, go to `clamscan` with limits off. Members over about 2 GiB are swept in overlapping slices.
- It uses Ensign's own clamd code as a library, so limits and verdicts are read the same way.
- Memory follows Ensign's rule for `clamscan` runs: a fixed share of RAM (`clamscan_memory_percent`), and only what fits in free memory after a reserve for the rest of the machine.
- Members it can't open are listed with the reason, never assumed fine.

**Results on real archives**

| Archive | Members | Unpacked | Time | Outcome |
|---|---|---|---|---|
| 3.6 GiB `.ova` | 3 | 3.6 GiB | 206 s | 2 checked in full, 1 swept |
| 3.3 GiB zip, all Deflate64 | 24 | 6.3 GiB | 111 s | all checked in full |
| 11.1 GiB zip | 295 | 18.9 GiB | 388 s | 291 checked in full, 4 swept |
| 74.6 GiB zip | 344,556 | 120.6 GiB | 3,596 s | 342,103 checked in full, 5 swept, 2,448 empty |

No member in any of the four was skipped. The `.ova` time is from an early version that sent one slice at a time. Peak memory stayed at or under the cap in every run.

**What it needed along the way**

- **Deflate64.** Windows uses this method for very large files in zips, and Python's zip reader can't unpack it. The `inflate64` library handles it. Each unpacked member is checked against the size and checksum the zip records.
- **ClamAV's scan-time limit.** ClamAV stops scanning any one file after two minutes by default. Large members hit it. `scan_fds_with_clamscan()` now takes an optional `max_scantime_ms` so a caller can lift it.

## Findings that affect Ensign today

- **The two-minute limit applied to Ensign's own large-file scans.** They did not pass `max_scantime_ms`, so a large file that needed longer was recorded as not fully scanned. Ensign now switches the limit off for its `clamscan` runs, and scans those files again once.
- **clamd remembers results for content it has already scanned.** Repeating test data makes timings look far better than they are. Benchmarks need non-repeating data, or clamd's cache switched off.

## Still not covered

Files and cases that none of the above can check.

**By how the file stores its contents**

- Encrypted archives, and archives using a game's own compression.
- Video and audio containers.
- Game packs with common compression inside (zlib or zstd chunks). They could be carved out and unpacked, but this was not built.

**Archive types the walker does not open**

- 7z and rar archives.
- Single compressed files that are not tars, such as `.gz`, `.xz` or `.zst`.
- Disk images: `.iso`, `.img`, `.vmdk`, `.qcow2`, and the disk inside an `.ova`. The image is swept, and the files inside it are never seen.
- An archive over 2 GiB nested inside another archive. It is swept as raw bytes and never opened.

**Inside archives the walker does open**

- Password-protected members.
- Members using a compression method other than Deflate64 that Python lacks.
- Bytes that sit outside any member, such as data added before or after the archive. The sweep covers these on the raw file.
- The zip index is trusted. A zip built to show different contents to different readers is not detected.
- Members over about 2 GiB get the sweep only: raw byte patterns, with no unpacking and no whole-file checks.

**In the sweep itself**

- Signatures tied to a file offset or to the end of the file. Now covered by the sweep's YARA pass (see Experiment 1).
- Whole-file hash signatures. Now checked by the sweep itself (see the last section).

## Open questions before any of this moves into Ensign

- Which status and report wording a walked archive gets. The experiments used "contents scanned" for a full check, and named swept or unopened members separately.
- Whether results are stored per archive, so an unchanged archive is not walked again. The largest test took an hour.
- A progress line, and a way to stop and resume.
- Automated tests. The walker was tested by hand against a real clamd.
- Speed with many small members: the largest archive managed about 95 members per second.
- Whether `inflate64` becomes an optional dependency.

## Research: how close to a verdict can a large file get

A literature and source review, not an experiment. It asked what other scanners do with files past their limits, and which checks could honestly tell more about a file ClamAV can't scan whole. Nothing here is built yet.

### ClamAV's limit is not going away

- ClamAV 1.2 lifted the 4 GB cap on the *total* data scanned per file or archive. The release notes say the per-file limit stays at 2 GB, and every file or embedded file over it is skipped.
- Raising the limit means moving every size and offset in every parser to 64-bit, not changing one constant. Maintainers have said so since 2021 ([#344](https://github.com/Cisco-Talos/clamav/issues/344)). The latest request ([#1490](https://github.com/Cisco-Talos/clamav/issues/1490)) was closed in May 2025, pointing to Talos's own [large archive scanner](https://github.com/Cisco-Talos/clamav-large-archive-scanner) as a stopgap.
- That tool extracts or mounts TAR, ZIP, ISO, VMDK, TAR.GZ and QCOW2 archives to a temporary folder, then scans the files inside. It's a useful reference design but writes everything to disk. Ensign's archive walker streams members from memory instead.
- A ClamAV developer warned on the mailing list that scanning a file as separate chunks "probably won't catch" most malware: many formats keep their structure at the end of the file. The sweep stays a net for raw byte patterns. A sweep with no hits never makes a file clean.

### What other scanners do

| Scanner | Default content limit | Past the limit |
|---|---|---|
| ESET | configurable maximum object size | not scanned. An archive cut short by a limit stays "unchecked" |
| Sophos (Linux) | none; whatever memory allows | the email gateway marks oversized content "unscannable" |
| Kaspersky Scan Engine | configurable; 0 means no limit | skipped |
| THOR (Nextron) | 30 MB for hashing and YARA | skipped. Its DeepDive mode scans in overlapping chunks, the same idea as the sweep. Archives have no limit in intense mode |
| Loki (Nextron, open source) | 5,000 KB | skipped. The project is in inactive maintenance |
| Velociraptor | none documented | left to the analyst |
| Bitdefender (YARA rules) | 50 MB | needs an on-demand scan |
| VirusTotal | 650 MB upload | advises uploading the files inside a bundle instead |
| Microsoft Defender for Storage | 50 GB | "not scanned", with its own result code |

None of them gives a verdict for content it skipped. Most have a separate state for it ("unchecked", "unscannable", "not scanned").

### Two separate questions, not one verdict

The review suggests keeping two things apart:

- **Coverage:** how much of the file got checked. *Not scanned* → *swept, no hits (partial)* → *contents checked* (every member of an unambiguous archive got ClamAV's full check) → *clean* (2 GiB or less, scanned whole).
- **Assurance:** what else is known about it. *Known origin* (a package, Steam or another store's manifest, a signed Flatpak commit). *No executable content* (a strictly validated data-only format). *Contains code* (a pickle model, scripts). *Opaque* (encrypted, or a game's own compression). *Ambiguous* (a zip that different readers see differently).

A large file's summary would read like "swept, no hits · known origin: Steam". It should never collapse into a single "clean".

### Checks worth building, best value first

1. **The two-part verdict above.** It's cheap, and everything else depends on it. Also check that clamd's `AlertExceedsMax` is on and that `PCREMaxFileSize` is at least the slice size, so regex signatures aren't silently skipped. *Since built:* `triage` keeps coverage and assessment apart, and clamd's settings no longer matter, since every file goes to `clamscan` with those limits lifted.
2. **More known-origin sources.** Epic (Legendary/Heroic), GOG (gogdl) and Flatpak/OSTree all keep local, per-file hashes, like Steam does. Games and runtimes make up most large-file bytes on a desktop.
3. **Strict validators for data-only model formats.** safetensors, GGUF and `.npy`, written in plain Python with exact byte accounting: every byte belongs to a declared tensor, nothing trails, and `.npy` object arrays (which are pickles) are refused. A file that passes holds nothing a loader would run. Never validate with the formats' own C parsers: llama.cpp's GGUF parser has had a long series of memory-safety CVEs.
4. **The archive walker, plus single-stream `.gz`/`.xz`/`.zst`.** It must refuse ambiguous zips. Read the local headers and the central directory separately, and require them to agree exactly, with no gaps, overlaps or extra bytes. USENIX Security 2025's "My ZIP isn't your ZIP" found disagreement between almost every pair of 50 zip parsers it tested. An ambiguous archive is reported as such, never half-checked.
5. **7z and rar**, through their own tools in a sandbox, streaming members to clamd. Encrypted means opaque.
6. **ISO and disk images** (pycdlib; Fox-IT's dissect in a separate process). At best this reaches "contents checked (allocated files)": free space, slack and encrypted volumes stay unchecked.
7. **Pickle scanners as detectors only.** Published detection rates range from 0% to 93% depending on the tool and the attack. A hit flags the file. No hit changes nothing.
8. **Game pack listings as triage.** Unreal, Unity, Source and Godot packs can be listed and their executable-looking entries checked. Oodle-compressed or encrypted packs stay opaque.
9. **Authenticode** (the `signify` library), shown as "signed by X (revocation not checked)". It's a hint about origin, never a clean verdict: stolen signing certificates are common.

### What would give false confidence

- Calling a sweep with no hits "clean".
- Trusting either of a zip's two directories on its own.
- Treating silence from a pickle scanner, a match in NSRL or another hash set, or an offline Authenticode check as "good". NSRL means *known software*, not *safe software*.
- Calling video or audio "no executable content". Media decoders parse attacker-controlled data.
- Patching ClamAV's 2 GiB constant in a fork. The crashes the limit was added to prevent would come back.

### Measured: whole-file hash signatures barely matter here

The sweep can't apply ClamAV's whole-file hash signatures (`.hdb`/`.hsb`), so the question was how many could ever match a file over 2 GiB. Counted on a current set of official databases, unpacked with `sigtool -u`:

| | Total | Any size (`*`) | Sized over 2 GiB |
|---|---|---|---|
| Hash signatures | 542,031 | 13 | 0 |
| Allowlist (`.fp`/`.sfp`) | 998 | 0 | 0 |

- A sized signature only matches a file of exactly that size. None is over 2 GiB, so none can match a large file.
- The 13 any-size signatures are 11 MD5 and 2 SHA-256, all for exploits of specific CVEs. The samples behind them are almost certainly small files, so a match on a file over 2 GiB is practically impossible.
- The allowlist can't apply to a large file either.

Ensign already stores every file's SHA-256, so the two SHA-256 signatures could be checked at no cost. The MD5 ones would need an MD5 computed during the sweep's read. Either is cheap, but it would change almost no verdicts. Its main use would be letting a sweep say "hash signatures checked" truthfully.

**Since built.** The sweep now checks the file's hashes against every hash signature that could match a file this large, following ClamAV's allowlists and ignore lists, and says "hash signatures checked" (see Large files in the README).

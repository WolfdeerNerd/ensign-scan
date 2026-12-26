# Scanning every file's raw bytes: design

Status: approved, built in the PR that adds this doc.

## The question
ClamAV doesn't scan the raw bytes of a file it types as HTML. `libclamav/scanners.c` says so: "CL_TYPE_HTML: raw HTML files are not scanned, unless safety measure activated via DCONF". It scans only the normalised text: whitespace made spaces, tags normalised, all lowercase, JavaScript decoded. So an "any file" (target 0) signature with an uppercase letter, or one that depends on exact whitespace or markup, can't match such a file. An HTML tag near the start of a file is enough, so a file can choose this.

### Goals
- Every file's raw bytes are scanned by ClamAV's signatures, as well as its normalised text.
- A file is clean only if both scans say so. A finding from either is a finding. A failure in either leaves the file not clean, with the reason.

### Non-goals
- Changing ClamAV's normal pass: the normalised-HTML (target 3) and JavaScript signatures need it.

## What was checked (clamscan 1.5.4, a made-up target-0 `.ndb` signature for an uppercase marker)
- **VERIFIED:** the marker is missed when an HTML tag from ClamAV's list (`<script>`, say) starts within roughly the first 1,000 bytes. That holds after plain text, after binary bytes, and in a shell script that only echoes the tag. With the tag at byte 1,023 or later, the file is typed as text and the marker is found.
- **VERIFIED:** members of compressed archives behave the same: a deflated ZIP member and a gzip stream were missed.
- **VERIFIED:** `--scan-html=no` (and `--normalize=no`) found the marker in every case tried.
- **VERIFIED:** a file starting with `MZ` (a Windows program's header), with the tag after it, was found by default: it's typed by its header first.
- **VERIFIED (source):** ClamAV's list of HTML markers mirrors `daily.ftm`, part of Cisco's daily database, and the raw skip is a DCONF flag the daily database can set. Both can change with any signature update.

### Riskiest claim, and what happened
Written before testing: *Ensign can tell which files ClamAV will type as HTML (an HTML-looking tag in the first 64 KiB, a superset of ClamAV's window) and scan only those a second time.* Refuted: Ensign can't see inside archives, which ClamAV unpacks and types member by member, and the marker list and the skip can change with the daily database. No check from outside ClamAV is a safe superset of what it does inside.

## Approaches
- **A (chosen): every clamscan run is made a second time with `--scan-html=no`.** Complete: it reaches archive members, and doesn't depend on ClamAV's marker list or DCONF. It costs a second ClamAV run, with its own signature load, for every batch.
- B: a second pass only for files that look like HTML, plus every possible container. Which files are containers is ClamAV's own typing again: ZIP, gzip, 7z, RAR, CAB, MSI, PDF streams, Office documents, mail, installers, files embedded in programs. A gap would fail silently. Rejected.
- C: one pass, with `--scan-html=no` only. That loses the normalised HTML and JavaScript signatures. Rejected.
- D: state it as a limit and do nothing. A file can choose to be HTML to ClamAV, so it can't only be stated. Rejected.

## Design
- `clamd._scan_fds_in` runs each batch twice (`_one_pass`): with the usual arguments, then with `RAW_PASS` (`--scan-html=no`) added. Each pass runs exactly as one did before: the same sandbox, limits, in-memory copies, crash recovery, files clamav can't read handed over another way, and the debug log's check with `--clamscan-debug`. The passes run one after the other, so memory is still one clamscan per batch.
- `clamd.with_raw_pass` combines each file's two results:
  - a signature from either counts, and every one is listed; a hit only the raw pass made says so;
  - a file neither flags is clean only if both said so; otherwise the pass that didn't stands (an error, or not fully scanned), saying which pass it was;
  - beside a hit, the other pass's error or limit is kept.
- Each file is reported once, after both passes.
- The sweep's slices and triage's re-check go through the same path, so they get both passes too. The sweep's YARA pass already reads raw bytes.
- Data version 9: every earlier clamscan verdict (clean, flagged, allowed, not fully scanned) is scanned again on the next run, the way version 5 did it. The sweep's results are swept again: their signature version is forgotten, which the sweep takes as due.

## Limits (stated)
- A second ClamAV run for every batch. After the first scan, only for new and changed files.
- The sweep's results are swept again only if `resweep_after_signature_updates` is on (default 30). With it set to 0, they're swept again as they change or as `resweep_after_days` comes round.

## Tests
- `tests/raw_pass_test.py`:
  - how the two results combine: clean/clean, a hit in either or both, an error or a limit in either;
  - a stand-in clamscan that skips raw bytes behind an HTML tag, as ClamAV does: the marker is found by the raw pass and said so; an error only in the raw pass stands; every file is reported once; two runs, the second with `--scan-html=no`;
  - the real clamscan, if installed: a made-up signature behind a `<script>` tag, plain and inside a deflated ZIP, is found;
  - the upgrade: which rows are scanned again, and which swept again.
- Falsified by: the second run without `--scan-html=no` (the marker is missed); ignoring an error in the raw pass (a file reads clean).

# A memory allowance for yara-x: design

Status: approved, built in the PR that adds this doc.

## The question

The sweep's YARA pass (`yarachild.py`) and triage's signature search (`sigsearch.py`) run yara-x in sandboxed child processes. Nothing limited their memory. yara-x keeps up to 1,000,000 matches per pattern (`yaraengine.MATCH_CAP`, which the match-cap design keeps), and a file that matches a pattern everywhere fills that, for every such pattern at once. Large files that are mostly zeros are ordinary (VM and disk images, game packs, sparse files), and patterns of zeros exist. If enough patterns flood on one file, the child can ask for more memory than the machine has. The kernel's out-of-memory killer then picks a process to end, which may be the desktop, not the child.

### Goals
- Each yara-x child has a memory allowance. Reaching it ends that search, and the file says so: "not fully scanned" in the sweep, "The search didn't finish" in triage, with the reason. Never "nothing found", never the sandbox's reason, never a risk to other programs.
- The allowance doesn't stop ordinary files from being searched.

### Non-goals
- Lowering MATCH_CAP: it would decide fewer signatures.
- clamscan's own memory: its limits are lifted by design, and `clamscan_memory_percent` only decides how many run at once. A separate question.

## What was checked (yara-x 1.25.0, Python 3.13, x86_64, kernel 6.18)

- **VERIFIED:** memory grows about 90 MiB per flooding pattern. 1 / 10 / 50 weak range rules over 256 MiB of zeros: 385 MiB / 1.2 GiB / 4.9 GiB peak RSS (the file's 256 MiB mapping included).
- **VERIFIED:** `RLIMIT_DATA` (the kernel's limit on the memory a process allocates itself: its heap and anonymous maps, not files it maps read-only) caps the match lists and still lets yara-x map a file larger than the limit. With 512 MiB, one flooding rule over a 3 GiB file of zeros finished normally.
- **VERIFIED, two ways of reaching it:** yara-x raises Python's `MemoryError` for some allocations. For others it can't recover from, Rust writes "memory allocation of N bytes failed" to stderr and aborts. Under the sandbox, the abort's signal call isn't allowed, so the process ends by SIGSYS, the same signal as a sandbox stop. Both were seen: `MemoryError` at 512 MiB with ten rules over 600 MiB; the abort at 256 MiB with ten rules over 32 MiB.
- **UNVERIFIED:** how many of ClamAV's real signatures flood on a file of zeros. A measurement on a real install will show it.

### Riskiest claim, and what happened
Written before the prototype: *a data limit set in the child caps yara-x's matches while still letting it map a file larger than the limit, and reaching it shows as an error the child can catch.* Held only in part. The cap and the mapping held. Reaching it is sometimes an abort, not a catchable error, and is then told apart from a sandbox stop by Rust's stderr line (below).

## Design

### The allowance
- A new setting, `yara_memory_percent`: the share of total RAM each yara-x process may allocate. Default 25, clamped to 5–75 with a warning, as `clamscan_memory_percent` is. On 16 GB that's 4 GiB: room for about 40 flooding patterns at once, beyond any ordinary file.
- Ensign works out the bytes (`yarachild.allowance`: total RAM from `sysconf`) and passes them on the child's header line. If total RAM can't be told, no yara-x child runs: the YARA pass isn't run (the file stays not fully scanned and says why), and triage says the search didn't finish.
- The child applies it with `setrlimit(RLIMIT_DATA)`, soft and hard, after loading its rules and before locking down. A child given no allowance, or one it can't apply, refuses to scan: it ends as the sandbox failing, with why.

### When it's reached
- `MemoryError`: the child exits with its own code (`yarachild.OUT_OF_MEMORY`).
- Rust's abort: the child ends by SIGSYS (or SIGABRT, where the call is allowed) with "memory allocation of N bytes failed" on its stderr.
- Either way: "the YARA pass needed more than its memory allowance (N GiB): the file matches some signatures' patterns too often to keep track of (yara_memory_percent sets the allowance)". In the sweep, the file stays not fully scanned and its slices still count. This doesn't count toward the two sandbox stops in a row that end a run's YARA passes. Nothing tries the file again with more.
- A child taken over by the file could write the abort line itself to get this reason instead of the sandbox's. It gains nothing: the file is not fully scanned either way, and the only other effect is not counting toward ending the YARA pass, which keeps more scanning.

### Limits (stated)
- A file can still make the YARA pass give up, now visibly and safely, instead of risking the machine.
- `RLIMIT_DATA` doesn't count the page cache the kernel uses for the file's mapping: that memory can be reclaimed, and the kernel already manages it.
- The allowance covers the rules the child loads as well as the matches.

## Tests
- `tests/yara_memory_test.py`, with made-up flooding rules over a made-up 32 MiB file of zeros:
  - the sweep's child with 256 MiB: fails with the allowance as the reason, not the sandbox's; with 4 GiB, the same file is scanned and every rule matches;
  - a child given no allowance, a non-number or 0, refuses (`FAILED`, "no memory allowance");
  - triage's search, the same two ways;
  - the setting: default 25, clamped with a warning, the bytes worked out from total RAM.
- `tests/sigsearch_test.py`: stand-in children ending each way (the child's own code; Rust's line, then SIGSYS) say the allowance.
- Falsified by: no `setrlimit` (the 256 MiB child finishes); not reading Rust's line (said as a sandbox stop); no refusal (a child without an allowance scans).

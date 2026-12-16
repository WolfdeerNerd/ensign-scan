# Sandboxing triage's signature search: design

Status: approved, built in the PR that adds this doc.

## The question

`triage` (and `report`, through `fpreport`) shows where a flagged file matches the signature ClamAV named. `sigmatch._search_parts` compiles each part to a yara-x rule and scans the file **in Ensign's own process** (`_yara_matches`: `scanner.scan(data)`, or `scanner.scan_file(path)` for files over 256 MiB). Under `sudo`, that is root running a parser on a file already known to be hostile. The sweep's YARA pass and the personal-information check each run in a sandboxed child; this search doesn't.

A second problem comes with it: for a file over 256 MiB, yara-x memory-maps the file. If the file is made shorter during the search, the kernel kills the process with SIGBUS (the reason yarachild exists). In triage that ends Ensign with no answer.

### Goals
- yara-x never reads a file in Ensign's own process. It runs in a child process that locks itself down first, one per file.
- Every way the child can fail shows as "the search didn't finish: <why>" on the parts it was searching, never as "not found".
- A file shrinking during the search is said as such, not a crash.

### Non-goals
- Hashing parts and PE-section parts (`_hash_parts`, `pe_sections`): plain Python (hashlib, struct), not a parser of the risky kind. They stay in process. Stated as a limit.
- The search without yara-x (Python's `re`, files up to 64 MiB, linear-time checks already in place): memory-safe Python, stays in process.
- Compiling the rules: the rule text comes from ClamAV's databases, not from the file. It stays in process, as the sweep's does.

## What was checked (yara-x 1.25.0, Python 3.13, x86_64, kernel Landlock ABI 7)

- **VERIFIED:** `Scanner.scan()` accepts only `bytes`: an `mmap` object raises `TypeError` (ran it).
- **VERIFIED:** under `sandbox.lock_down_reader()` (the personal check's list: no call that names a file), a child that reads a memory file (memfd) with `pread` into bytes and calls `scan(bytes)` found the needle in a 100 MiB file. Peak memory: 235 MiB (about twice the file: one read buffer, one copy).
- **VERIFIED:** under `sandbox.lock_down_here([fd])` (the sweep's YARA lockdown: Landlock, one file), `scan_file("/proc/self/fd/N")` found both needles in a 3 GiB sparse file. Peak RSS 3.1 GiB, which is file pages mapped from the page cache, not memory taken (the sweep's YARA pass behaves the same today).
- **VERIFIED:** a probe call not on the list (`getrusage`) ended the child with SIGSYS, so the lists were really applied.
- **UNVERIFIED:** aarch64 (no machine here; CI's arm job runs the sweep's lockdown and would run these tests).
- **VERIFIED (measured with the change):** one more process per file searched costs about 45 ms (a 100 KB file, one part: 0.05 s against 0.003 s in process; 2 cores, Python 3.13, yara-x 1.25.0).

### Riskiest claim, and what happened
Written before the prototype: *one route for every size: the child `mmap`s the descriptor and hands the map to `scan()`, so no call that names a file is needed and Landlock isn't required.* Refuted: `scan()` takes only `bytes`. Hence the two routes below.

## Design

One child per file searched, started by a new module `sigsearch.py` (parent and child side, like `yarachild.py`), reusing `childproc.run` and `sandbox`.

### Two routes, by how the file is searched today
1. **Held in memory** (files up to 256 MiB read whole, and `report`'s samples): the bytes already hashed are written to a memory file (memfd) and handed over read-only, as `personal.check_bytes` does. So the content searched is exactly the content hashed. The child locks down with `lock_down_reader()` (no call that names a file; Landlock added where the kernel has it), reads the memory file into bytes, and calls `scan()`. Works without Landlock, like the personal check.
2. **Searched where it is** (over 256 MiB): the descriptor triage already holds is handed over. The child locks down with `lock_down_here([fd], owner)` (Landlock required; under sudo, file access as the file's owner), then `scan_file("/proc/self/fd/N")`. Without Landlock this route can't run, as for the sweep's YARA pass. Triage still re-hashes the file afterwards, as it does now.

### The exchange
- Parent → child (stdin): for each part, its serialized compiled rule and the window ClamAV requires it in, if any (`byte N`, `bytes lo-hi`).
- Child → parent (stdout, JSON, at most 64 KiB): for each part, the number of distinct matches, the first 20 (offset, length), sorted, whether any falls inside its window, and the seconds it took; or yara-x's error for that part.
- The answer is checked like yarachild's: only the parts asked about, each once; counts are whole numbers; each offset inside the file and each length within it; at most 20 matches, sorted and unique, and exactly min(total, 20) of them; a window answer only where a window was sent. Anything else means the child's answer is refused, and the search didn't finish.
- The parent still reads the few bytes shown for each match (from its own copy or descriptor), and still writes every note, so no text from the child reaches the screen except yara-x's error message, shown through the existing escaping (`childproc.said`).
- Slow parts are still logged by the parent, from the time each part reports (a child taken over can make the time up; it's a log line only).

### How it fails (never toward "not found")
| What happens | What triage shows |
|---|---|
| Child stopped by the sandbox (SIGSYS) | Each part searched: "The search didn't finish: the sandbox stopped it …" (with the journalctl hint) |
| SIGBUS on route 2 | "The search didn't finish: the file changed while it was searched (it got shorter)" |
| Any other exit, no answer, an answer too long or malformed | "The search didn't finish: <reason>" |
| Sandbox couldn't be set up (FAILED) | "The search didn't finish: it couldn't be sandboxed (<reason>)" |
| Route 2 without Landlock | "Not searched: this kernel has no Landlock, which searching a file this large needs" |
| No list of system calls for this CPU | Both routes impossible: the search without yara-x is used (files up to 64 MiB), with the reason said once, just as when yara-x isn't installed |
| yara-x raised on one part | That part: "The search didn't finish: <yara-x's message>" (today's wording) |

Decided: after a child fails, nothing searches the file a weaker way (Python's `re` would be safe, but a file that brought the search down is better shown as such than half-answered).

### Limits (stated)
- A child taken over can still answer "not found". The sandbox keeps that the only harm (the same line the README has for the other two sandboxes).
- Route 1 holds about twice the file (up to ~512 MiB for a 256 MiB file) in the child, plus Ensign's own copy. Today it's about one copy in Ensign's process. Accepted: no cap added.
- Route 2 needs Landlock.
- One more process per file searched (about 45 ms, measured above).

## Tests (each written failing first)
1. The search runs in a child: with yara-x's scanner made to raise in Ensign's own process, triage still finds a part's match. Falsifier: searching in process.
2. Route 1 searches the bytes held in memory: a sample handed in (as `report` does) is what's searched, not the file on disk.
3. A child ended by SIGSYS, by SIGBUS, and one answering malformed JSON, too many matches, an offset outside the file, or an unknown part: each part says the search didn't finish, with the reason, and is not "not found" (fake child via an injectable argv, as the yarachild tests do).
4. Route 2 without Landlock (patched `landlock_abi`): "Not searched", with the reason.
5. No system-call list (patched `machine`): falls back to the search without yara-x, with the reason.
6. Existing sigmatch tests (windows, the match cap, logic expressions) pass unchanged through the child.
7. A real lockdown test on the CI runners (both routes), as the sweep's YARA tests do.

## PR order
One PR: `sigsearch.py`, `sigmatch` calling it, `sandbox` unchanged (both lockdowns exist), README ("The sandbox the signature search runs in"), CHANGELOG, this doc. No Agent Guide change: no field changes, only the wording of notes.

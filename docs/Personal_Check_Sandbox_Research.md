# Sandboxing the personal-information check: research

The question: the personal-information check (`personal.py`) reads whole files that ClamAV flagged, some of them made to attack whatever reads them. How should the process that reads them be confined? Tags: **VERIFIED** (with how), **UNVERIFIED**, **CONTRADICTED**.

## How it runs today

- **VERIFIED** (code, main as of #203): `Checks` (the infected list) runs `_check()` in a child process per file when more than one worker is allowed, and in Ensign's own process with one worker. `triage` and `report fp` call `check()` in Ensign's own process. `report fp` also calls `check_bytes()` on a sample cut from a large file, in Ensign's own process.
- **VERIFIED** (code): the child (`_in_worker`) gets the file as an open descriptor, inherits Ensign's stdin (a terminal, when Ensign was started from one), runs as Ensign's user (root under `sudo`), and has no sandbox. If it fails for any reason other than an unreadable file, the file is checked again in Ensign's own process.
- **VERIFIED** (code): every caller treats an `OSError` from the check as "couldn't be checked": `report fp` refuses the report, triage says so, the infected list says so. Nothing reads a failed check as "nothing personal".
- **VERIFIED** (code): `triagereport.py` runs `check_bytes()` on the triage report Ensign itself wrote, as a last safety net. That's Ensign's own text, not the flagged file.

## What the check does

- **VERIFIED** (code): `_check()` reads the file in 8 MiB chunks and runs fixed regular expressions over each chunk, plus over UTF-16 runs. The patterns are Ensign's own; only the data is hostile. It hashes what it reads with `hashlib`.
- **VERIFIED** (code, and the trace below): `_check()` calls `_patterns()` each time, which calls `_you()`. That stats the home folder, looks the user up (which opens `/etc/passwd` and tries `nscd`'s socket), and reads the hostname. So as written, the check needs to open files and sockets while it runs.
- **UNVERIFIED**: whether CPython's `re` or `hashlib` has a memory-safety bug reachable from crafted data. The risk is much lower than for a native file parser (yara-x, ClamAV): the patterns are fixed and simple. The sandbox is for the case where one exists.

## The prototype (deleted)

The riskiest claim, written down first: *after building its patterns, the check runs to the end with no system call that takes a path (no `openat`, `stat`, `newfstatat`, `statx`), using only the open descriptor it was given, and gives the same result as without the sandbox.* What would refute it: the process is killed partway, or the trace shows a path call during the check.

- Setup: Python 3.13.18, Linux 6.18, x86_64. A process imported `ensign_scan.personal`, built its patterns, then applied `sandbox._confine()` with the YARA list minus `openat`, `newfstatat` and `statx`. No Landlock. It then ran `_check()` on its stdin (a regular file) and wrote the JSON result.
- **CONTRADICTED** at first: with `_check()` unchanged, it was killed at once by `stat("/root")`, from `_you()` inside `_patterns()`.
- **VERIFIED**: with the patterns built before the lockdown and reused, it ran to the end. After the lockdown it made only `read`, `lseek`, `fstat`, `brk`, `munmap`, `write`, `rt_sigaction` and `exit_group` (strace, 50 MB file).
- **VERIFIED**: on a 1.2 GB made-up text file (random letters, made-up emails, AWS-style keys and passwords, some as UTF-16), the result was byte-for-byte identical to the unsandboxed run: 170 s against 165 s, one run each.
- **VERIFIED**: a sandboxed worker costs about 120 ms per file on a 2-core machine, almost all of it Python starting and importing Ensign (the lockdown itself didn't measurably add to it; 20 runs each). Today the single-worker path, `triage` and `report fp` pay none of it.
- Not checked: aarch64 (the list would be the YARA list's aarch64 names minus the path calls); an import made late inside `_check()` on a path not exercised (`human_size`, imported only when the file shrank mid-read).

## What follows

- With no path calls allowed, seccomp alone keeps the worker to the descriptors it holds: it can't open, create or change any file, whatever Landlock does. **VERIFIED** for `openat` (a call not on the list kills the process: seccomp's allowlist, checked in `sandbox_test.py`). Landlock adds a second layer where it exists, and isn't needed for the first.
- Under `sudo`, the user it runs as matters little once it can't open anything, signal or trace anything (`kill` and `ptrace` aren't on the list) or use `ioctl`. It can still hold root's user ID; dropping every capability removes root's power over file permissions and terminals.

## Open questions

1. Which callers move into the sandboxed worker: the infected list only, or every check of a flagged file's content (`triage`, `report fp`, and `report fp`'s sample)?
2. When a worker fails or is stopped: today's fallback (check in Ensign's own process) undoes the sandbox. "Couldn't be checked" instead?
3. Without Landlock: run with seccomp alone, or not at all?
4. Under `sudo`: stay root with no capabilities, switch to the file's owner (as the YARA child does), or to `nobody`?

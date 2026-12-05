# A sandbox for the YARA pass: research

Tested 2026-12-05. Conditions for every test below, unless a line says otherwise: Linux 6.18, x86_64, Landlock ABI 7, Python 3.13, yara-x 1.25.0 (Ensign requires `>=1.23,<2`). Rules were synthetic: 30,000 rules of the shape Ensign's converter writes (hex bytes with `??` and bounded jumps), 5.2 MiB once serialized, plus one rule for a planted string. Files were random data with that string planted.

Tags: **VERIFIED** (checked, and how), **UNVERIFIED** (not checked yet), **CONTRADICTED** (a check says otherwise).

## The problem

The sweep's YARA pass runs yara-x over files too large for ClamAV (over 2 GiB). Those files can be built by an attacker, and yara-x parses them, so a bug in yara-x (or in the engine it compiles rules into) could be made to run the attacker's code. Today that code would run in `yarachild.py`'s child process with no sandbox: as you, or as root with every capability under `sudo`, with network access, the right to start programs, and write access to everything that user can write. `clamscan` has had a sandbox since 0.13.0; the YARA pass is the other place Ensign hands hostile files to a parser.

## What yara-x needs

- **VERIFIED** (calling it with each type): yara-x's Python `Scanner.scan()` takes only `bytes`. A memory map or a memoryview of the file is refused with `TypeError`. So a file over 2 GiB can only be scanned with `scan_file(path)`, by a path. Ensign already passes `/proc/self/fd/N`, the open file it hands the child.
- **VERIFIED** (`strace -f` of a child loading the rules and scanning a 300 MiB file): the child is one process. It starts no threads (no `clone`, `fork` or `vfork`), opens no sockets, and makes about 35 different system calls, all of them also on `clamscan`'s list.
- **VERIFIED** (same trace): reads outside the Python and yara-x install folders (`/proc/self/maps`, `/proc/sys/vm`, `/dev/urandom`) happen while Python and yara-x are imported and the rules are loaded, not during the scan.

## Locking down after the rules are loaded

The prototype loaded the rules first, then applied the same Landlock and seccomp code the `clamscan` launcher uses, inside the child itself, and only then scanned. Landlock allowed reading the one file and nothing else; nothing could be written; the system calls were `clamscan`'s list.

- **VERIFIED**: the planted string was found in a 300 MiB file (2.4 s, the same as without the sandbox) and in a 3 GiB file with the string near its end (4.0 s).
- **VERIFIED** (that the sandbox was really in force): after the scan, opening another file was refused (`Permission denied`), and creating a socket ended the process (`SIGSYS`).

## Which file it may read

- **VERIFIED**: Landlock's rules are fixed when they're applied; no rule can be added afterwards. So a child that reads only "the file it was given" can scan one file. A child that lives for a whole sweep, as today's does, would need Landlock to leave reading unrestricted.
- **VERIFIED** (as root, dropping to another user in a child): opening `/proc/self/fd/N` checks the file's permissions again, as the new user. A mode-600 file the new user can't read is refused, whether the process is dumpable or not. Reading from the descriptor itself still works, but yara-x can't scan a descriptor.

## Under sudo

Run with `sudo`, Ensign opens files as root, and the file may belong to anyone. Two ways for a child that isn't root to read it, both prototyped as root against a mode-600 file owned by another user, with Landlock limiting reads to that one file:

- **(a) `nobody` with one capability, `CAP_DAC_READ_SEARCH`** (read any file, which Landlock narrows to this one). **VERIFIED**: the string was found, and `/etc/shadow` was refused.
- **(b) the file's owner, with no capabilities.** **VERIFIED**: the string was found, and `/etc/shadow` was refused.
- **VERIFIED** for (a): the capability survives the user switch with `PR_SET_KEEPCAPS`, and `capset` leaves it as the only one.

## Not checked yet

- **UNVERIFIED**: start-up time with ClamAV's real rules. With the synthetic rules, starting Python, importing yara-x and loading the rules took 1.3 s. The real number of rules Ensign builds isn't known here (no ClamAV databases in the test machine); `ensign-scan update-rules` prints it.
- **UNVERIFIED**: 64-bit ARM. Only x86_64 was traced.
- **UNVERIFIED**: other Python and yara-x versions. Arch moves both; the system calls could change.
- **UNVERIFIED**: a `SIGBUS` (the file shrinking mid-scan) inside the sandbox. It should end the child as it does today; not tested.

## Decided

1. Under `sudo`: (b), the file's owner, with no capabilities.
2. Without Landlock: no YARA pass. Seccomp alone can't limit which files the child reads or writes (see the design doc).

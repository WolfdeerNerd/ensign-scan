# Weak signatures

**Question:** the sweep's YARA pass leaves out ClamAV body signatures whose longest run of fully known bytes is shorter than 4 (`MIN_FIXED_RUN` in `ensign_scan/bigrules.py`). Those signatures are never checked on files over 2 GiB. What would keeping them cost, and would they find anything on real large files?

**Outcome:** since 0.16.0 the sweep no longer leaves them out: they're built into rule sets of their own (`any_weak`, `pe_weak`, `elf_weak`) and searched in a second YARA pass (see the README's Large files section). The benchmark still compares the main rule sets only: at the default threshold of 4 the weak ones are in their own sets, which it doesn't scan; at a lower threshold they join the main sets. So the comparison it prints is the same as before.

`weak_bench.py` builds the rules at the default threshold and at lower ones, then scans each file given with each build. For each threshold it reports:

- how many signatures the threshold adds;
- how many of those yara-x refuses to compile;
- how long the build took;
- for each file: how long the YARA pass took, and which signatures matched that the default build doesn't have.

It only reads ClamAV's databases and the files given. It writes nothing and doesn't open Ensign's database. The output names no file or path: files are numbered, with their size and the rule sets used.

## Running it

From the repo root, with a Python that has yara-x. Ensign's own works, if it's installed with pipx:

```
PYTHONPATH=. ~/.local/share/pipx/venvs/ensign-scan/bin/python \
    experiments/weak-signatures/weak_bench.py FILE [FILE ...]
```

- `--db-dir`: ClamAV's database folder (default `/var/lib/clamav`).
- `--thresholds`: the thresholds to compare (default `4,3,2,1,0`).
- `--all-rules`: scan every file with every rule set (any file, Windows programs, Linux programs), whatever kind of file it is. The worst case for cost, without needing a large program to test on.

Each file is read once, untimed, before anything is timed, so no threshold pays for the disk while another gets the cache.

Every file is scanned once per threshold, so a run over several large files takes a while.

## Results

**First run** (ClamAV databases: daily 28198, main 63, bytecode 339; yara-x 1.25.0). Four files from 2.1 to 19.1 GiB, none of them a program (a desktop search index, and shader caches), so only the "any file" rules applied:

- 390 signatures are left out as too weak at the default threshold of 4. A threshold of 3 takes in 362 of them, and 2 takes in all of them: none has a known run shorter than 2, so 2, 1 and 0 build the same rules.
- yara-x refused none of them.
- Nothing more matched on any file.
- The YARA pass was no slower with them; it was faster at the lower thresholds, but that run read each file cold only for the first threshold, so the timings compare cache, not rules. (The untimed first read is the fix.)

About 96% of the rules (51,869 of 54,102) are for Windows programs, which that run never used. Next: the same files with `--all-rules`.

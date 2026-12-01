# Weak signatures

**Question:** the sweep's YARA pass leaves out ClamAV body signatures whose longest run of fully known bytes is shorter than 4 (`MIN_FIXED_RUN` in `ensign_scan/bigrules.py`). Those signatures are never checked on files over 2 GiB. What would keeping them cost, and would they find anything on real large files?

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

Every file is scanned once per threshold, so a run over several large files takes a while.

## Results

Not yet written up.

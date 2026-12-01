"""What leaving out ClamAV's "too weak" body signatures costs, and what
keeping them would cost.

The sweep's YARA pass skips a signature whose longest run of fully known
bytes is shorter than bigrules.MIN_FIXED_RUN (4). This builds the rules at
that threshold and at lower ones, then scans each file given with each
build, and reports, per threshold:

  * how many signatures the lower threshold adds, and how many of those
    yara-x refuses to compile;
  * how long building and compiling took;
  * per file: how long the YARA pass took, and which signatures matched
    that the default build doesn't have.

Only reads: ClamAV's databases and the files given. Nothing is written,
and Ensign's database isn't opened. The output names no file or path:
files are numbered, with their size and kind. Signature names are
ClamAV's own.

Run from the repo root, with a Python that has yara-x (Ensign's own, if
installed with pipx):

    PYTHONPATH=. ~/.local/share/pipx/venvs/ensign-scan/bin/python \\
        experiments/weak-signatures/weak_bench.py FILE [FILE ...]

Options: --db-dir (default /var/lib/clamav), --thresholds (default 4,3,2,1,0),
--all-rules (scan every file with every rule set: any file, Windows and
Linux programs, whatever the file is; the worst case for cost). Each file
is read once, untimed, before anything is timed, so no threshold pays for
the disk while another gets the cache.
Takes as long as it takes: every file is scanned once per threshold.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from ensign_scan import bigrules, yaraengine
from ensign_scan.fsutil import human_size


def kind(path: str) -> list[str]:
    """The rule buckets the sweep would use for this file (scanner._yara_one)."""
    with open(path, "rb") as f:
        head = f.read(64)
        buckets = ["any"]
        if head[:4] == b"\x7fELF":
            buckets.append("elf")
        elif head[:2] == b"MZ" and len(head) >= 64:
            f.seek(int.from_bytes(head[60:64], "little"))
            if f.read(4) == b"PE\0\0":
                buckets.append("pe")
    return buckets


def took(seconds: float) -> str:
    return f"{seconds:.1f}s" if seconds < 120 else f"{seconds / 60:.1f} min"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--db-dir", default="/var/lib/clamav")
    ap.add_argument("--thresholds", default="4,3,2,1,0")
    ap.add_argument("--all-rules", action="store_true",
                    help="scan every file with every rule set, whatever kind of file it is")
    args = ap.parse_args()
    engine = yaraengine.find()
    if engine is None:
        print(yaraengine.MISSING)
        return 1
    thresholds = sorted({int(t) for t in args.thresholds.split(",")}, reverse=True)
    files = []
    for i, f in enumerate(args.files, 1):
        size = os.path.getsize(f)
        buckets = ["any", "pe", "elf"] if args.all_rules else kind(f)
        files.append((i, f, size, buckets))
        print(f"file {i}: {human_size(size)}, rules: {'+'.join(buckets)}")
    for i, f, _size, _ in files:   # untimed: every timed pass then reads the same way
        start = time.monotonic()
        with open(f, "rb") as fh:
            while fh.read(1 << 24):
                pass
        print(f"file {i}: read once in {took(time.monotonic() - start)} (not counted)")
    print(f"{engine.label}, ClamAV databases: {', '.join(f'{k} {v}' for k, v in sorted(bigrules.read_databases(Path(args.db_dir))[2].items()))}")

    baseline_hits: dict[int, set[str]] = {}
    baseline_count = None
    for n in thresholds:
        bigrules.MIN_FIXED_RUN = n
        start = time.monotonic()
        result = bigrules.build(Path(args.db_dir), engine)
        built = time.monotonic() - start
        start = time.monotonic()
        loaded = bigrules._ready(engine, result)
        compiled = time.monotonic() - start
        total = sum(result.counts.values())
        if baseline_count is None:
            baseline_count = total
        print(f"\n=== MIN_FIXED_RUN = {n} ===")
        print(f"  rules: {total} ({total - baseline_count:+d} against {thresholds[0]}); "
              f"build {took(built)}, compile {took(compiled)}")
        for why, count in result.skipped.items():
            print(f"  skipped: {count:>7}  {why}")
        for i, path, size, buckets in files:
            start = time.monotonic()
            names: set[str] = set()
            failed = None
            for bucket in buckets:
                try:
                    hits = engine.scan_file(loaded.compiled[bucket], path, 7 * 24 * 3600)
                except yaraengine.ScanFailed as exc:
                    failed = str(exc)
                    continue
                names |= {h.meta.get("clamav_name", h.rule) for h in hits}
            scanned = time.monotonic() - start
            names.discard(bigrules.SELFTEST_NAME)
            if n == thresholds[0]:
                baseline_hits[i] = names
            new = sorted(names - baseline_hits.get(i, set()))
            line = f"  file {i}: {took(scanned)} ({human_size(size / scanned) if scanned else '-'}/s), " \
                   f"{len(names)} signature{'s' if len(names) != 1 else ''} matched"
            if failed:
                line += f", FAILED: {failed}"
            print(line)
            if n == thresholds[0]:
                for name in sorted(names):
                    print(f"      matched: {name}")
            for name in new:
                print(f"      only with this threshold: {name}")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

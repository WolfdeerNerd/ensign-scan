# Design: yara-x's match cap must never hide a match silently

## Intent

yara-x keeps at most 1,000,000 matches of one pattern in one file (`max_matches_per_pattern`, its default). Past that, further matches aren't recorded. A rule whose condition looks for its pattern within a range of offsets, written `$a in (x..y)` ("a match of `$a` starting anywhere from x to y"), then can't see a match beyond the cap. A file over 2 GiB that repeats a signature's bytes a million times before the real one hid it from the sweep's YARA pass, with no word.

## What was checked (yara-x 1.25.0, Python bindings)

- `$a in (4899990..4900010)`, with the pattern repeated 1.1 million times before that offset: no match. A loop of `$a at` checks: no match either.
- A single `$a at N` ("a match starting exactly at N"): matched past the cap. yara-x checks one fixed offset directly.
- `#a` (how many matches of `$a` were recorded) stops at exactly 1,000,000.
- With `max_matches_per_pattern(2_000_000)` the range rule matched.

## Approaches

1. **Raise or lift the cap.** Every match is held in memory, and a file of one repeated byte sequence can fill the cap for many patterns at once. A higher cap multiplies the worst case, and lifting it is a memory-exhaustion path. Not taken.
2. **Keep the cap, and make reaching it visible (taken).** For every rule whose condition is a range, `bigrules` writes a companion rule with the same pattern and the condition `#a >= 1000000`, marked `undecided = true` and carrying the same signature name. The two are kept together through the build.

## How it works

- `yaraengine.MATCH_CAP` is the cap. The YARA child sets it on every scanner, so the companions' threshold and the real cap can't drift apart if yara-x's default changes.
- The child reports a companion's match as **undecided**, and only when the rule itself didn't match: a match found inside the range before the cap decides it.
- The parent checks undecided names like hits: each must be a signature from the rules it handed out, at most once, and not also a hit. There are at most 200, plus a count of any more.
- The sweep names undecided signatures in the file's record (first among the notes) and on screen. The file stays not fully scanned. The YARA pass did run, so the file isn't swept again every run for it.
- The per-file counts (undecided, and the "N more signatures" count) are reset at the start of each file, so a file whose pass fails never carries the one before's.

## How it fails

A match past the cap is said as "couldn't be decided", never as nothing. A file with at least 1,000,000 matches of the pattern and none inside the range is also called undecided, which is the safe side. A rule with a single offset, or with no offset at all (a plain `$a`), needs no companion.

## Limits (stated)

- The cap stays 1,000,000.
- An undecided signature isn't called a hit. A crafted file can still turn a would-be detection into "not fully scanned", but no longer into silence.

## Cost

On a synthetic set of 20,000 range rules (random 8-byte patterns) over a random 256 MiB file, on a 2-core machine with yara-x 1.25.0, the scan took the same time with and without companions: 1.34 s at best, either way. That fits yara-x searching each shared pattern once. Compiling took 2.8 s instead of 1.4 s, and that happens once per run. Not yet timed on ClamAV's real databases.

## Tests

- `tests/bigrules_test.py`: a range rule gets a companion and a fixed offset doesn't; through a real sandboxed child, the pattern repeated 1.1 million times before the real one is undecided, never silence, while under the cap the real one is a hit and nothing there is nothing; the child's answer is checked for undecided names like hits; the counts are reset after a failed pass.
- `tests/sweep_test.py`: an undecided signature is named in the record and on screen, with or without a hit, and only for the file it was found in.

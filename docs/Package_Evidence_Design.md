# Design: "unchanged since the package" needs evidence

## Intent

"Installed by X, unchanged since" (the FROM_PACKAGE state in `pkgdb`) is the most reassuring thing Ensign says about a file. It feeds:

- the "Likely false positive" label under a flagged file;
- a dormant change acknowledged on its own (`history`);
- the end of the package check for a flagged file (`pkgcheck`);
- startup entries folded into a count (`persistence`);
- `--verify-packages`' "all installed files match".

It used to mean "the package manager printed nothing against this file". It now means "the package manager checked this package, and nothing differed".

## Goals and non-goals

Goals:

- A package counts as checked only with positive evidence.
- Any output Ensign can't place, and any exit code that doesn't fit a finished check, leaves the files "owned, couldn't be compared", with the reason.

Non-goals:

- Checking files against package archives ourselves.
- Changing what MODIFIED means.

## What each package manager gives

- **pacman** (`pacman -Qkk <pkg>...`) prints one summary line per package it checked: `examplepkg: 3 total files, 0 altered files`. Checked against real output: backup-file lines, then the summary, exit 0. The 2012 patch that added `-Qkk` prints `examplepkg: no mtree file` and returns early, with no summary, for a package with no record to check against. Today's source wasn't checked.
- **dpkg** (`dpkg --verify`) prints only differences. dpkg(1): exit 0 on success, 1 when "a check or assertion command returned false", 2 for a fatal error. What it prints for a package with no md5sums isn't documented; a warning line is the likely shape.
- **rpm** (`rpm -V`) prints only differences. rpm(8): "On success, 0 is returned, a nonzero failure code otherwise". There's no separate code for "something differs".

## The rule

1. Every non-empty output line is either placed (a difference, or a pacman summary) or kept as unparsed. Warnings and errors are no longer skipped.
2. `details()`:
   - The check didn't run or finish: every owned file is OWNED (as before).
   - An unparsed line, or a doubt from the exit code: every owned file the package manager said nothing against is OWNED, with that line or doubt as the reason. Ensign can't tell which package it was about, so none is trusted.
   - pacman: a package with no summary line leaves its files OWNED ("pacman printed no summary for X, so it may not have checked it").
   - A file the package manager did say differs stays MODIFIED in every case. Before, an unparsed line turned it into OWNED too, which hid a real difference.
3. Exit codes:
   - dpkg: anything but 0 or 1 is a doubt, and so is 1 with no difference printed.
   - rpm: non-zero with no difference printed is a doubt. Non-zero with differences printed is taken as "some files differ", since rpm gives no way to tell the two apart.
4. `--verify-packages` says "all installed files match" only with no unparsed line and no doubt, and prints the doubt when there is one.

## How it fails

Every gap ends as "owned, couldn't be compared" with a reason. Nothing new can become FROM_PACKAGE. The cost is more "couldn't be compared" lines on a system whose package manager prints extra warnings: the safe side, and each line says why.

## Limits (stated)

- dpkg and rpm confirm nothing per package, so for them silence (with every line placed and a fitting exit code) is still what "unchanged" rests on.
- For rpm, a non-zero exit that came with differences printed is trusted as "some files differ".
- `--verify-packages` on pacman checks every installed package, and Ensign has no list of them to compare with the summaries. There, a package missing its summary is caught only if pacman printed some other line about it.

## Unverified

- pacman's exit code when a real file is altered (the summary line is what's relied on, not the exit code).
- What dpkg prints for a package with no md5sums file, and how rpm reports `%ghost` and `%verify(not …)` files.

## Tests

`tests/pkgdb_test.py`, with made-up packages, runs the real parsers on faked command output:

- pacman: real output with backup-file lines (the other files are FROM_PACKAGE, the backup file MODIFIED as config);
- pacman: a missing summary, and "no mtree file";
- pacman: an unplaced error line, where a real difference stays MODIFIED;
- dpkg: a warning line, exit 2, and exit 1 with nothing printed;
- rpm: non-zero with nothing printed, non-zero with a difference, and an error line;
- the `--verify-packages` wording.

`tests/persistence_test.py` and `tests/package_checks_test.py` run the new doubts through the real `origins()`/`details()` and the package check.

Each test fails with its check taken out.

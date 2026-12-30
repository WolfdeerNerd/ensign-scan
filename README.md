<div align="center">

<br>
<br>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/WolfdeerNerd/ensign-scan/main/assets/ensign-logo-dark.svg">
  <img src="https://raw.githubusercontent.com/WolfdeerNerd/ensign-scan/main/assets/ensign-logo-light.svg" alt="Ensign" width="470">
</picture>

**A local-first ClamAV file scanner for Linux.**

[Install](#installation) · [Usage](#usage) · [Roadmap](https://github.com/WolfdeerNerd/ensign-scan/blob/main/ROADMAP.md) · [Security](https://github.com/WolfdeerNerd/ensign-scan/blob/main/SECURITY.md) · [Contributing](https://github.com/WolfdeerNerd/ensign-scan/blob/main/CONTRIBUTING.md) · [Report a bug](https://github.com/WolfdeerNerd/ensign-scan/issues/new/choose)

</div>

---

Greetings!

Ensign was originally a personal project. I liked clamscan, but I noticed it would keep breaking on certain files in my system — permission denials when clamd's own user couldn't read a path, files rejected outright for exceeding clamd's size limit, broken symlinks pointing at files that no longer exist, and a genuinely bizarre recursive mess with Steam's Proton Z: drive that kept re-scanning snapshots of snapshots of itself (more on that further down). On top of that, temp files have a way of vanishing between one moment and the next — the world of seemingly quantum temp files is terrifying.

I decided to make a logic brain for this madness, Ensign. The idea was for Ensign to walk the entire system and log every file in an SQLAlchemy database. That database file is kept locally on **your** system. The db includes the id, filepath, filename, file hash (left blank for credential files: they're scanned, but no hash of them is kept), file size, modification time (mtime_ns), inode change time (ctime_ns), the version of ClamAV's signature database it was last scanned under, scan status, scan result, threat name, last time file was scanned, when Ensign first recorded it, and when its record was last updated.

The idea was to be as paranoid as possible when designing this. That being said, it is completely possible that someone else will notice something I missed and that in itself, is okay.

**Status: alpha.** Ensign has so far been used only by its author, on Arch Linux. Expect rough edges, and treat its reports as advice: you make the final call. CI runs the test suite on every pull request, every push to `main`, and weekly, on Python 3.11 through 3.14 and in Arch, Debian and Fedora containers, with live ClamAV and package-manager checks.

## Disclaimer
Ensign is an independent project. It is not affiliated with Ensign InfoSecurity, The Ensign Group, the U.S. Navy or the U.S. Government.

Most of the code in this repo was written by Claude, working under my direction. The architecture and design decisions are mine. Every change goes through testing before it's merged, and before each release we sweep the code for bugs repeatedly and patch most, if not all, of what turns up. Feel free to scrutinize this code, I welcome any flaws that are found. This project is not perfect, the same way I am not. A wise man loves correction, a fool abhors it.

## License

Ensign is released under the MIT License. See the `LICENSE` file.

## Installation

Ensign needs Python 3.11 or newer and ClamAV: its daemon (`clamd`) running, and its command-line scanner (`clamscan`), which scans every file.

**With pipx (recommended on Arch):**
```
sudo pacman -S --needed python-pipx clamav
pipx install ensign-scan
```
Arch marks the system Python as externally managed, so a plain `pip install` outside a virtual environment is refused. pipx installs Ensign into its own isolated environment and puts the `ensign-scan` command on your `PATH`. Update it later with `pipx upgrade ensign-scan`.

This also installs yara-x, the engine for the sweep's YARA pass on files too large for ClamAV (see Large files). Already have Ensign from before 0.10.0? Upgrading brings yara-x with it:
```
pipx upgrade ensign-scan
```

**For runs with `sudo`** (protected mode, the independent check, uninstalling root's files): sudo looks for commands only in the system's folders, so it won't find the copy pipx put in `~/.local/bin`. Don't give sudo that copy's path instead: anything running as you can change it, and sudo would run the change as root. Install a second copy that only root can change:
```
sudo pipx install --global ensign-scan
```
It goes in `/opt/pipx`, with the command in `/usr/local/bin`, both root's. It's separate from your own copy: update it with `sudo pipx upgrade --global ensign-scan`, and remove it with `sudo pipx uninstall --global ensign-scan`. Older pipx releases don't have `--global` (or take it only before the command): if yours refuses it, update pipx. When a command tells you to use `sudo` and sudo won't find a copy like this, Ensign says so.

**With pip, in a virtual environment (any distro):**
```
python3 -m venv ~/.venvs/ensign
~/.venvs/ensign/bin/pip install ensign-scan
~/.venvs/ensign/bin/ensign-scan --help
```

**From a git clone** (to read or change the code, or to run the latest commit before a release):
```
git clone https://github.com/WolfdeerNerd/ensign-scan.git
cd ensign-scan
sudo pacman -S --needed python-sqlalchemy python-rich clamav
python3 main.py --help
```
`main.py` runs straight from the clone with no install step. The Requirements section below has the pip alternative. If you want the `ensign-scan` command from a clone, install it into a virtual environment with `pip install .` from the repo folder.

Either way, read the first-run note under Usage before your first scan.

**Upgrading from before 0.8.1:** Ensign's folders were renamed from `ensign` to `ensign-scan`, matching the package and the command, so they can't collide with another program's folder. On its first run, 0.8.1 moves the old folders (`~/.config/ensign/` and `~/.local/share/ensign/`) to the new names itself and says so. It only does this when it's clearly safe:
- the new folder doesn't exist yet;
- the old folder holds only files Ensign creates (so it's never another program's);
- no other Ensign run is going;
- nothing names the old paths (`--config`, `$ENSIGN_CONFIG` or `data_dir`);
- and the folder can be renamed in one step (same filesystem; nothing is ever copied).

If any check fails, Ensign keeps using the old folder, and each run prints a notice at the start and the end saying why and how to move it by hand:
```
mv ~/.config/ensign ~/.config/ensign-scan
mv ~/.local/share/ensign ~/.local/share/ensign-scan
```
Do that while no Ensign run or scheduled scan is going. Either way, if a script or timer names an old path, update it. If you never had the old folders, there's nothing to do.

### Uninstalling

```
sudo ensign-scan --uninstall
```
This deletes everything Ensign made, yours and root's:
- your config and data: `~/.config/ensign-scan`, `~/.local/share/ensign-scan`, and the pre-0.8.1 `ensign` folders if they hold only Ensign's files;
- in a `data_dir` your config moved elsewhere, only Ensign's own files (and the folder, if that leaves it empty);
- root's: `/etc/ensign-scan` and `/var/lib/ensign-scan`, which hold root's config and data and every user's protected-mode copies.

It lists every path and its size first, offers to save your decisions (allowances, allowed folders, acknowledged startup entries and Steam findings) to a JSON file in your home, and goes ahead only when you type `uninstall`. `--yes` doesn't skip that, and it refuses without a terminal. It also refuses while a run is going. Under `sudo`, your files are deleted by a process running as you, never as root, so a symlink in your home can't turn it against anything else. Without `sudo`, only your own files go, and it says what of root's is left.

What stays, and is only pointed out: the program itself (the end of the output says how to remove it, for the way it was installed: `pipx uninstall ensign-scan`, a venv, a checkout, or a package), ClamAV, which you installed separately (Ensign never installs it; the output says how to remove it if you only had it for Ensign), and any timer, service or cron job you set up to run Ensign. The saved decisions file can't be imported yet; it's there to look up what you allowed.

## Requirements

This section is for running Ensign from a source checkout; an installed copy (above) pulls in its own dependencies.

To get started with Ensign you need Python 3.11 or newer, SQLAlchemy, rich and yara-x. Ensign requires Python 3.11+ specifically for the `tomllib` module, used for config parsing.

A `requirements.txt` file is included.

If you have pip installed, the command is (yara-x included):
```
pip install -r requirements.txt
```

If you have pacman installed, the command is:
```
sudo pacman -S --needed python-sqlalchemy python-rich
```

pacman has no yara-x, the engine for the sweep's YARA pass (see Large files), and Arch refuses a plain `pip install` outside a virtual environment. Without it, everything works except that pass, and each sweep says it's off. To have it, run the checkout from a virtual environment:
```
python3 -m venv --system-site-packages .venv   # keeps pacman's sqlalchemy and rich
.venv/bin/pip install yara-x
.venv/bin/python main.py --help
```
Under `sudo`, use the same interpreter: `sudo .venv/bin/python main.py ...`.

### A note for non-Arch users

Ensign's core scanning, hashing, and database tracking are plain Python + SQLAlchemy + ClamAV — nothing Arch-specific. It should run on any Linux distro with Python 3.11+ and ClamAV installed.

The one exception is package verification: `--verify-packages`, the "owned by package …" context line under infected files, and the "Likely false positive" label. These ask your package manager which package owns a file and whether it still matches what the package installed. Ensign picks the package manager from `/etc/os-release` (setting: `package_verification`, default `"auto"`). It supports pacman (Arch and derivatives), dpkg (Debian, Ubuntu and derivatives) and rpm (Fedora, RHEL and its rebuilds, openSUSE). On any other distribution, package verification is skipped cleanly with a note saying why, and every other command works the same. dpkg's records are MD5 checksums: good for catching accidental or careless changes, not an attacker who deliberately builds a file with a matching checksum.

`notify-send` (desktop notifications) isn't Arch-specific either — it's standard Linux tooling available on most major distros, just under a different package name (e.g. Debian/Ubuntu: `libnotify-bin`).

## What Ensign Touches, and What It Can't See

### Network

Ensign makes no network connections. It talks to clamd over a local Unix socket (`clamd_socket` in your config) and nothing else. Virus-signature updates come from ClamAV's own `freshclam`, a separate program that you run or schedule yourself. It is the only networked part of the setup, and it is not part of Ensign. A run warns when the signatures are older than 3 days (`signature_max_age_days`), which usually means freshclam has stopped running.

### Programs Ensign runs

| Program | When | What for |
|---|---|---|
| `clamscan` | For every file Ensign scans | Scans them, in batches, twice (the second time over their raw bytes), with ClamAV's limits lifted (three raised) and every matching signature reported (see How Your Files Are Scanned). Each file is handed over as an in-memory copy. Found only in the system's own folders, never through your `PATH`. Always inside a sandbox (see below). Under `sudo`, as the `clamav` user |
| `pacman -Qkk` / `dpkg --verify` / `rpm -Va` | Only with `--verify-packages` (whichever matches your distribution) | Read-only integrity check of installed files |
| `pacman -Qo` / `dpkg-query -S` + `dpkg-query -W` / `rpm -qf` `<file>` | When listing infected files (whichever matches your distribution) | Read-only lookup of which package owns a flagged file |
| `pacman -Qo` + `pacman -Qkk <package>` / `dpkg-query -S` + `dpkg --verify <package>` / `rpm -qa` + `rpm -V <package>` | At the end of a scan with flagged files, and for `--clamav-report` | Read-only check of whether a package installed a flagged file and it's unchanged: the "Likely false positive" label (see False Positives) |
| `pacman -Qo` + `pacman -Qkk <package>` / `dpkg-query -S` + `dpkg --verify <package>` / `rpm -qa` + `rpm -V <package>` | Only with `--persistence`, for new or changed startup entries outside your home folder | Read-only check of whether a package installed the entry, and whether it still matches (see Persistence Audit) |
| `notify-send` | At the end of a run, if installed | Desktop notification |
| `sh`, `sleep`, `gdbus` | After an infected-files alert | Closes that notification after its timeout: a small `sh` waits out the timeout, then runs `gdbus` |
| `pgrep` | When sending an infected-files alert | Checks whether a Steam game is running (see Alerts) |
| Ensign's own Python | Before every `clamscan` run | A small launcher (`ensign_scan/sandbox.py`, run with `python3 -I -S`) that locks itself down and then becomes `clamscan` (see The sandbox `clamscan` runs in) |
| Ensign's own Python | When the sweep's YARA pass runs | One process per file, which locks itself down before reading it (see The sandbox the YARA pass runs in). Under `sudo`, with the file owner's file access |
| Ensign's own Python | When a flagged file is checked for personal information (the infected and allowed lists, `triage`, `report`) | One process per file, which locks itself down before reading it (see The sandbox the personal-information check runs in) |
| `file --brief --mime-type` | For `report` | Names the flagged file's type in the report, from its first 4 MiB, given on stdin |
| `crontab -l` | For `uninstall` | Lists your cron jobs that run Ensign, so it can point them out. It changes none |

Ensign never changes permissions on your files, and never asks you to. It also never deletes, quarantines or edits a file: it reports. The one thing it deletes is its own files, when you ask with `--uninstall` (see Uninstalling). The only permissions it sets are on its own files, when you run `sudo ensign-scan --protect` (see Protected mode).

### The sandbox `clamscan` runs in

`clamscan` reads files that may have been made to attack it, and ClamAV fixes security bugs in its file parsers several times a year. So Ensign never starts it directly. It starts a small launcher of its own, which locks itself down and then becomes `clamscan`. From then on, `clamscan`:

- can read only the system's own folders (`/usr`, `/lib`, `/lib64`, `/etc`), its signature folder, and the files it's handed;
- can write only a private folder made for that run in `/var/tmp` (mode 700, removed afterwards);
- can't run any other program;
- can make only the system calls it needs. Anything else (opening a network or Unix socket, starting a process, tracing another one) ends it at once;
- can't set any file's dates. ClamAV's RAR support tries to, on each file it unpacks; the call is refused ("not permitted") and the scan goes on with the same result. Allowing it would let a `clamscan` taken over by a crafted file change the dates on your files, which Landlock doesn't cover;
- can change or read only its own process: a call that names another one (changing its limits, say) ends it;
- has no terminal, even when Ensign runs in one: it starts in a session of its own, and a terminal on its input or output is swapped for `/dev/null`. Otherwise it could type into your terminal, a command your shell would run after Ensign exits;
- can't gain privileges, and leaves no core dump of what it was reading.

The first three use Landlock, a Linux security feature any program can use on itself, without root; the system calls use seccomp. Under `sudo`, the launcher builds the rules as root, drops to the `clamav` user, and only then locks down. It never runs `clamscan` as root: asked to with no other user to switch to, it refuses, and nothing is scanned.

**If the sandbox can't be applied, nothing is scanned.** `clamscan` never runs without it: the files are recorded as errors ("not run"), never clean, and Ensign says why at the start of the run. When that happens:

- **No Landlock.** It needs Linux 5.13 or newer with Landlock turned on; Arch's kernel has it. On an older machine, `--allow-no-landlock` runs `clamscan` with the rest of the sandbox: its system calls stay limited and it can't gain privileges, but it can read and write anything the user it runs as can (under `sudo`, the `clamav` user). Ensign says so at the start of every such run. Where Landlock exists, the flag changes nothing: it's always used.
- **A CPU without a list of system calls.** There are lists for x86_64 and 64-bit ARM (aarch64). The ARM list is checked by running the real `clamscan` through the sandbox on an ARM machine in the tests, not on an Arch Linux ARM install. On any other CPU, every file is recorded as not scanned.

If the sandbox ends `clamscan` partway through a batch, the file it was on is recorded as an error, and the rest of the batch is scanned again. The file may have been made to attack ClamAV. Or an update to ClamAV or the C library needs a system call the list doesn't have yet. In that case it happens on every run: if the sandbox ends `clamscan` twice before any file is reported, the rest are recorded as errors rather than tried one by one, and the message says what's likely. Either way, the kernel logs which call it was: `sudo journalctl -k -g type=1326` shows a line with `syscall=` and its number. The tests trace `clamscan`'s system calls against the list every week, on the newest Arch packages and on ARM, to catch a new one before it reaches you.

What it costs: about 10 to 30 milliseconds per `clamscan` run, measured on two machines. Verdicts were identical with and without it.

### The sandbox the YARA pass runs in

The sweep's YARA pass (see Large files) runs yara-x, inside Ensign's own Python, on files over 2 GiB that may have been made to attack it. So each file gets a process of its own, which loads the rules, then locks itself down before it reads a byte of the file. From then on, that process:

- can read only the one file it was handed, already open. It can't open any other file, for reading or writing (Landlock, with no folders allowed at all);
- can make only the 33 system calls a scan needs (reading, memory, threads, the clock). Anything else, opening a socket, starting a program, or `ioctl` (the call that controls a terminal or device), ends it at once (seccomp);
- has no terminal, can't gain privileges, and leaves no core dump;
- under `sudo`, checks every file access as the file's owner: it can read what the owner can read, and nothing the owner can't (a root-owned file is read with root's permissions, but without the powers that let root ignore them). The process itself stays root's, with no capabilities: Linux checks a signal against a process's own user, so the owner's programs can't pause it (a sweep waiting forever) or fake the sandbox stopping it.

One process per file because Landlock's rules can't be widened once set: a process locked down to one file can never be handed the next.

**Without Landlock, there's no YARA pass.** Unlike `clamscan`, it has no `--allow-no-landlock`: without Landlock, a file that took over yara-x could read and write anything its user can, and under `sudo` that's root for root's files. Large files are still swept in slices; each one swept says the YARA pass wasn't run and why, and stays not fully scanned. The same goes for a CPU without a list of system calls (there are lists for x86_64 and aarch64). Such files aren't swept again on every run for a pass that can't run.

If the sandbox ends the YARA process on a file, that file is recorded as not fully scanned, with the reason, and the run goes on. If it happens on two files in a row, the rest of that run gets no YARA pass, and says so: it's more likely an update to yara-x needs a new system call than two crafted files in a row. `sudo journalctl -k -g type=1326` shows which call it was. A file that makes the YARA process reach its memory allowance (see Large files) is said as that, not as the sandbox stopping it, and doesn't count toward the two.

Its answer is checked too, since a process taken over writes it: each hit must name a signature from the rules it was handed, once, at an offset inside the file. Anything else means the YARA pass didn't finish, and the file stays not fully scanned. What a sandbox can't do is make the answer trustworthy: a file built to take over yara-x could make it say nothing matched. The sandbox keeps that the only harm it can do.

### The sandbox the personal-information check runs in

The personal-information check (see Triage) reads every flagged file whole, and some were made to attack whatever reads them. So each file is checked in a process of its own, which gets from Ensign what identifies you, builds what it looks for, then locks itself down before it reads a byte of the file. From then on, that process:

- can make only 27 system calls (reading and writing what it already has open, memory, signals, the clock), and **none of them names a file**. It can't open, create, change or even look up any file: it has only the file it was handed, already open and read-only, and the pipes to Ensign. Anything else, a socket, starting a program, `ioctl`, ends it at once (seccomp);
- has no terminal, can't gain privileges, isn't dumpable (its own user can't attach to it or change its memory), and leaves no core dump;
- under `sudo`, stays root, with no capabilities: it never opens anything, so whose permissions it has changes nothing it can do.

It doesn't need Landlock: the missing calls are what keep it from files. Where the kernel has Landlock, it's added anyway, allowing no path at all. A sample cut from a large file (for `report`) is handed over the same way, in memory, read-only.

A file the sandbox stops the check on, or one it can't be sandboxed for (a CPU Ensign has no list of system calls for, say), is "not checked for personal information", with why, and gets no report. It's never checked in Ensign's own process instead.

What a sandbox can't do: make the answer trustworthy. A file built to take over the check could make it answer "nothing found". Ensign checks the answer's shape and shows only its own wording, but it can't tell a lie from the truth. The sandbox keeps that the only harm it can do.

### The sandbox the signature search runs in

`triage` and `report` show where a flagged file matches the signature ClamAV named (see Triage). With yara-x, that search reads a file already known to be hostile, so it runs in a process of its own, one per file, which gets the signature's parts from Ensign, then locks itself down before it reads a byte of the file:

- **A file of up to 256 MiB** (and `report`'s samples) is handed over as a copy in memory, read-only: the very bytes Ensign hashed. The process locks down like the personal-information check's (above): no system call it can make names a file, so it can't open, create, change or look up any, with or without Landlock.
- **A larger file** is searched where it is, like the YARA pass's: the process can read only that file (Landlock), under `sudo` with its owner's permissions. Without Landlock, a file this large isn't searched with yara-x, and triage says why.

Either way, it has no terminal, can't gain privileges, leaves no core dump, and has the YARA pass's memory allowance (see Large files). Only the search runs there; the rules are built by Ensign from ClamAV's databases, and hashing the file and reading a Windows program's sections stay in Ensign's own process, in Python, which is memory-safe: a crafted file can make them answer wrongly, not run code.

Whatever stops the search (the sandbox ending it, the file getting shorter meanwhile, an answer that isn't a proper one) shows on each part as "The search didn't finish", with why: never as not found. Nothing then searches the file a weaker way. On a CPU Ensign has no list of system calls for, yara-x isn't used for this at all: the search without it runs (files up to 64 MiB), and triage says why. Its answer is checked like the YARA pass's, and the same holds: a file built to take over yara-x could make it answer "not found"; the sandbox keeps that the only harm it can do.

### What Ensign can't see

- **Files you can't read.** Ensign opens each file as you, so a file your user can't open isn't scanned.
- **Directories Ensign can't enter.** They are skipped, and each run ends with an "UNREADABLE DIRECTORIES" section listing them. The list is rebuilt every run, so nothing about it is stored in the database.
- **Symlinked directories.** They are never walked into (see the Proton note below). Symlinks to individual files are followed and scanned.
- **Excluded paths.** Whatever you list under `excludes` is not scanned. (`snapshot_roots`, which skipped files in folders that looked unchanged, was retired in 0.12.1: every file is checked each run. A config that still sets it loads, with a note.)
- **Files that vanish mid-scan.** Temp files and browser caches come and go; they are counted as skipped, not as errors.
- **Most of what's inside files over about 2 GiB.** No ClamAV tool can scan a file that large, so Ensign marks it **not fully scanned**. With the sweep on, it still checks the raw bytes in slices, plus a YARA pass for the signatures slices miss, but nothing inside compressed or encrypted content (see Large files).
- **What's inside encrypted archives and documents.** Without the password ClamAV can't look inside an encrypted ZIP, RAR or 7z archive, a password-protected PDF, or an encrypted Office file. Ensign asks ClamAV to say so (`--alert-encrypted`) and marks such a file **not fully scanned**, never clean. A PDF that anyone can open (one that only restricts editing) is decrypted by ClamAV and scanned as usual.
- **Files that run across the parts of a split archive.** An archive cut into parts, such as a RAR set (`name.part1.rar`, `name.part2.rar`, ... or `name.rar`, `name.r00`, ...) can hold a file that starts in one part and ends in another. Ensign hands ClamAV one file at a time, so it can't unpack that file, and it answers "OK" for each part. Each part says it's a part in its own header, which Ensign checks as it hashes the file, so every part is marked **not fully scanned**, never clean. That includes the first part of a self-extracting set, a program with the archive inside it. The same goes for the first and last parts of a split ZIP set (`name.z01`, ..., `name.zip`), which say so in their own bytes, and the first piece of a split 7z set (`name.7z.001`), whose index lies past its end. The parts in between have nothing in them to go on, so they're marked by name: `.z01` to `.z99`, `.r00` to `.r99`, and a three-digit number after `.7z`, `.zip` or `.rar` (`name.7z.002`). A name only ever marks a file for a look, never clears one; a bare `.001` isn't marked.
- **Anything ClamAV has no signature for.** Ensign is a file scanner built on ClamAV. It doesn't look at memory or running processes, and a clean result only means "no known signature matched". It doesn't prove a file is safe.

### Malware running as you

Your config and your database belong to you, so only you (and root) can change them. That also means anything running as your user can change them, malware included. Here is what it could do, and what notices:

| It changes | Effect | What notices |
|---|---|---|
| `excludes` or `scan_targets` in your config | Its folder is never scanned, and nothing says so | Nothing in your own runs. In protected mode it can't change your config |
| `clamd_socket` in your config, pointed at a fake clamd it runs itself | Not a verdict (every verdict is `clamscan`'s), but its signature version decides when files are scanned again | Ensign refuses a clamd running as you (see How Your Files Are Scanned). In protected mode it can't change your config |
| A `clamscan` of its own, earlier in your `PATH`, or a signature folder it can write to | Every file would be reported clean | Ensign looks for `clamscan` only in the system's own folders and refuses one, or a signature folder, that anyone besides root (and `clamav`, for the folder) can change (see How Your Files Are Scanned) |
| An allowance (its file's hash, signature name and engine) | That hit is reported as "allowed by you" for as long as the file stays the same | The "Allowed by you" count at the end of each run, and `--list-allowed`. In protected mode it can't add one |
| An acknowledged startup entry | The persistence audit stops listing its entry | `persistence_acknowledged.log`, which sits in the same folder, so it could edit that too. In protected mode it can't acknowledge one |
| The Steam watch's records, or an acknowledgment | A Workshop item or an update isn't listed | Nothing in your own runs. In protected mode it can't acknowledge one, but the watch's record of each game stays in your database |
| The sweep's YARA rules (`yara/` in your data folder) | Nothing: that's a copy for you to read. The sweep builds the rules it uses, and reads ClamAV's hash signatures, from ClamAV's own databases (root's) each time | — |
| A file's record, set to clean | The file isn't sent to ClamAV again until the next signature rescan (`rescan_after_signature_updates`) | The signature rescan, unless your config was also changed to switch it off. A record claiming a newer signature version than clamd has is rescanned at once |
| The history (`history`) | A past hit, a move or a purge disappears from it | Nothing in your own runs. A run with `sudo` keeps root's own history, which only root can change |
| Ensign itself, if it's installed where you can write (a checkout, a venv in your home, `pip install --user`), or the command you type: an alias, a `PATH` entry, or a variable like `LD_PRELOAD` or `PYTHONPATH` set in your shell's startup files, which could also run an older copy of Ensign that doesn't know protected mode | Anything, protected mode included. Under `sudo`, the changed code runs as root | Nothing Ensign can do. Install it where only root can write if this matters to you. A change to your shell's startup files shows up in the persistence audit |

**The independent check is a run with `sudo`.** Root keeps its own config, database and persistence baseline, which only root can change (see Running with `sudo`), so none of the changes to your config or database reach it. It only helps if Ensign itself is installed where only root can write: a copy you can change runs your changes as root. A run with `sudo` now and then scans everything by its own record, and its persistence audit compares against its own baseline.

### Protected mode

Protected mode keeps your config and your decisions (allowances, folder allowances, acknowledged startup entries and acknowledged Steam findings) where only root can write them, so nothing running as you can change them. It's optional, and nothing changes until you turn it on:

```bash
sudo ensign-scan --protect
```

It shows your config and asks before changing anything. Then:

- **Your config** is copied to `/etc/ensign-scan/users/<your uid>/config.toml`. Your runs use that copy from then on, and never read `~/.config/ensign-scan/config.toml`. Change it with `sudoedit /etc/ensign-scan/users/<your uid>/config.toml`. `--config` and `$ENSIGN_CONFIG` are refused: if a run says one was set and you didn't set it, find out what did.
- **Your decisions** are kept in `/var/lib/ensign-scan/users/<your uid>/decisions.db`. It **starts empty**: the allowances and acknowledgments in your own database aren't carried over, since root never reads a file you can write, and anything running as you could have added to them. Your user can't change them: `--allow`, `--allow-folder`, `--acknowledge` and the rest are refused when you run them as yourself. Change them with `sudo` and `--protected` instead (below).
- **Your verdicts** (each file's last scan result) stay in your own database. Something running as you could still mark a file clean there, but only until the next signature rescan checks it again. A file marked allowed with no allowance behind it counts as infected: in `--list-infected` and `--list-allowed` straight away, and in its record from the start of your next run.
- **Only you can read root's copies.** Each file is root's (mode 600), with an ACL entry that lets your user read it and nothing else. This needs a filesystem with ACL support, as ext4, btrfs and xfs have. Without it, `--protect` refuses and changes nothing. The folder holding them is yours alone to pass through (mode 700, plus an ACL entry for your user); the folders above it are mode 711: anyone can pass through, nobody can list them.
- **Every run checks root's copies first,** the way runs with `sudo` check their own: owned by root, and in folders only root can change. If a check fails (a file replaced, made writable by others, or unreadable because its ACL was lost in a restore), the run stops and says why. It never falls back to your own config. That includes a folder on the way that can't be passed through any more: if either side shows `--protect` was run on this machine, the run stops. One case can't be told apart, and isn't: if root closes both `/etc/ensign-scan` and `/var/lib/ensign-scan` (no `x` permission for others), your runs can't see either side, which is also how those folders can look on a machine where nobody ran `--protect`, and they run unprotected. `--protect` leaves both passable; only root can close them.

**Changing your decisions** takes `sudo` and `--protected`, which says you mean your protected decisions, not root's own:

```bash
sudo ensign-scan --protected --allow PATH
sudo ensign-scan --protected --allow-folder FOLDER --signature NAME
sudo ensign-scan --protected --persistence          # list what's new against your baseline
sudo ensign-scan --protected --acknowledge PATH     # or --acknowledge-all
```

`--unallow` and `--unallow-folder` work the same way. Without `--protected`, `sudo` changes root's own decisions, as before.

When a new version of Ensign changes how decisions are stored, your runs can't upgrade root's file, so they stop and say so. Any `sudo ensign-scan` command upgrades every protected user's file in place, keeping its owner, mode and ACL.

- **The evidence is root's own scan.** Root never reads your database, so a file can be allowed only if root's own records say it was flagged: scan it with `sudo` first (`sudo ensign-scan PATH`). It's hashed again before it's allowed, as always, so only the content root saw flagged can be allowed.
- **Root's runs keep flagging it.** Root's decisions stay separate, so a run with `sudo` is still an independent check. Your own runs mark the file allowed on their next pass.
- **Acknowledgments** are checked against your protected baseline, and logged in a log only root can read, next to the decisions file.

**Undo it** with `sudo ensign-scan --unprotect`. Your runs then use your own config and database again, as they are at that moment, so check them.

**What it doesn't cover:**
- A copy of Ensign you can write to, or the command you type (see the table above).
- Your own database being made to attack Ensign as it reads it. Your runs still parse a file you can write, and a file crafted against SQLite could change what that run does. It can't reach root's copies or a run with `sudo`.
- Root's own runs. They keep their own config and decisions, as before, so a run with `sudo` stays an independent check.
- `sudo`'s remembered password. By default sudo remembers it for a few minutes in the terminal you used, and a program started from that terminal in that time can use it without asking you. Run `sudo -k` after changing settings to make sudo forget it.


## How Your Files Are Scanned

Every verdict comes from `clamscan`, ClamAV's command-line scanner, never from clamd's answer. Past most of its limits, ClamAV skips part of a file and still says "OK", even with `AlertExceedsMax` on: HTML and script normalisation, regular-expression signatures, and programs hidden inside other files (checked in ClamAV 1.5.4's and 1.5.5's source, and by test: a planted signature was missed past each of these; see [`docs/ClamAV_Engine_Diagnostics.md`](docs/ClamAV_Engine_Diagnostics.md)). Those limits can only be lifted on `clamscan`'s command line, for each run; clamd's are set once, in its config. So Ensign runs `clamscan` with them lifted, three raised instead (see Large files, which also says what can't be lifted), and asks clamd only for its signature version, its signature folder and how much memory it uses.

Ensign opens each file itself, as you, and hashes it. Then it hands the file to `clamscan` as an in-memory copy: the kernel copies the bytes into a file held in memory that only `clamscan`'s user can read, never onto disk. So:

- **No permission setup is needed.** Earlier versions suggested `setfacl` commands granting the `clamav` group read access to whole directory trees. That's no longer needed, and Ensign no longer suggests it: a recursive grant gave `clamav` standing access to everything under a directory, including files created later, which is far more than a scan needs. If you applied those grants before, you can remove them with `sudo setfacl -R -x g:clamav <dir>` and `sudo setfacl -R -d -x g:clamav <dir>`.
- **The hash and the verdict are for the same bytes.** Ensign hashes the in-memory copy again before `clamscan` reads it. If the file changed in between, the copy is scanned as it is, and the record keeps the copy's hash with the verdict, so the two always describe the same bytes; the file is scanned again next run, since it changed. The copy also closes a gap: given an open file, `clamscan` turns it back into a path and opens that, so a file swapped in at that path in the moment between would be scanned instead. A file larger than free memory allows right now (after a reserve for everything else) is read by its path anyway, and the run says so.
- **`clamscan` is found only in the system's own folders** (`/usr/bin` and the like), never through your `PATH`, and only if root alone can change it. Its signature folder must be one only root and `clamav` can change. Anything running as you could put a `clamscan` in `~/.local/bin` that answers "OK" for every file, or empty a signature folder it can write to. If either check fails, Ensign stops before scanning anything and says why. It also runs `clamscan` without the dynamic loader's variables (`LD_PRELOAD` and the like).
- **The package manager and Ensign's other helpers are found the same way.** `pacman`, `dpkg` and `rpm` (whose answers are evidence about where a file came from), `file`, the desktop notifier, `pgrep` and `crontab` are run from the system's own folders, only if root alone can change them, and with the dynamic loader's variables (`LD_PRELOAD` and the like) removed. A package manager that can't be used that way counts as unavailable, and `--verify-packages` says why.
- **If `clamscan` crashes** part-way through a batch (a crafted file can do that), the file it was on is recorded as an error and the run says so right away, and the rest are scanned again in a new run, so one bad file can't take a whole batch's results with it.
- **Ensign refuses a clamd running as root.** clamd parses untrusted content, and ClamAV advises against running it as root. If yours does, Ensign stops before scanning anything and tells you how to fix it (`User clamav` in `clamd.conf`).
- **Ensign also refuses a clamd running as you** (under `sudo`, as the user who ran it). A real clamd runs as its own account, `clamav`. One running as you is most likely a stand-in, put there by a program running as you; its signature version decides when files are scanned again. Ensign stops before scanning anything and tells you how to see what owns the socket.

**Credential files are scanned, and no hash of them is stored.** A file whose path matches a high-confidence credential pattern (SSH and GPG private keys, password-manager vaults, crypto wallets, cloud credentials; see `ensign_scan/secrets.py`) is scanned like any other file. A name is whatever the file's creator picked, so it can't decide whether a file is scanned: before 0.8.6 these files were never opened, and a payload named `invoice.kdbx` or `wallet.dat` anywhere on disk went unscanned. What the match changes is what Ensign keeps: the database holds the file's path, verdict and threat name, and no hash of it, since a hash of a short secret (a `.netrc` password, say) can be confirmed by guessing. A file found infected does get its hash stored, because it's malware then and `--allow` needs it, and so does an executable, which holds no secret. The hash is still worked out in memory for each scan. `clamscan` reads Ensign's in-memory copy, on this machine. Ensign runs it without any option that keeps what it reads: the temporary files it unpacks from archives go in a private folder in `/var/tmp`, which is deleted when it's done, and nothing is logged. Ensign never edits clamd.conf.

- **`~/.ssh/authorized_keys`, `authorized_keys2`, `config` and `rc` are scanned and watched**, and keep their hash. They hold no secrets, but they decide who can log in and what runs, so an intruder edits them to get back in. If one changes between runs, or appears where it didn't exist before, the run ends with an "SSH FILES CHANGED SINCE LAST RUN" section. A change you made yourself shows up there too; it's there so no change goes unnoticed.

The first run of 0.8.6 scans, once, the files earlier versions recorded as `classified` without opening them.

**`never_open_credentials` (off by default) leaves some credential files unscanned.** Set it to `true` in the config if you'd rather an application's own credential files were never hashed or scanned. A file is left alone only if all of these hold: it's at that application's usual place (an SSH key in `~/.ssh`, a Chromium, Chrome or Brave `Login Data`, Firefox's `key4.db`, gcloud's `credentials.db` or `access_tokens.db`, or `/etc/krb5.keytab`), it's owned by the user running Ensign (under `sudo` that's root, so files in your home are scanned), it isn't executable, it hasn't been found infected before, and its first bytes are that format's fixed start (only those are read). It's recorded as `classified`. Everything else is scanned as usual, including KeePass vaults and PuTTY keys, which have no usual place. The trade-off: anything running as you can write to those places, so a file left unscanned there could be malware wearing the right header. The run says so at the start while it's on. Turned off again, the files it left unscanned are scanned at the next run.

**A credential name on a file that isn't that credential is reported.** Some credential formats always start the same way: KeePass databases (`.kdbx`, `.kdb`), PuTTY keys (`.ppk`), SSH private keys (`id_rsa`, `id_ed25519` and the like), Kerberos keytabs (`.keytab`), and the SQLite stores browsers and gcloud keep passwords and tokens in (`Login Data`, `key4.db`, `credentials.db`, `access_tokens.db`). For a file with one of those names, Ensign reads its first 32 bytes while it has the file open for the scan. Those bytes are the format's fixed start and hold nothing secret. If they don't match, the run ends with a "NAMED LIKE A CREDENTIAL FILE, BUT ISN'T ONE" section listing the file, why, and ClamAV's verdict, and the file keeps its hash like any other. Malware borrows names like these to look harmless (MITRE ATT&CK T1036.008), so it's worth checking where each one came from; a file you know may just be misnamed. The section is shown every run until the file changes. Plaintext formats with no fixed start (`.netrc`, `.git-credentials`, cloud config files) aren't checked, since their first bytes can be the secret itself, and neither are formats whose layout couldn't be confirmed (`wallet.dat`, Electrum, KDE Wallet). A matching start doesn't prove a file is harmless, since a header can be copied, but `clamscan` still scans the whole file.

The first run of 0.3.0, after upgrading from 0.2.x or earlier, removes the hashes older versions stored for credential files (overwriting them on disk, not just deleting the rows) and rescans files that were permission errors before. A backup or filesystem snapshot of the database taken earlier still holds the old hashes. Don't run an older Ensign against the same database afterwards: it hashes every file it scans, credential files included, and would store those hashes again.

## Threading & Worker Sizing

Ensign works on several files at once with a thread pool: the workers open, hash and queue files, and `clamscan` scans them in batches alongside (see Large files).

Worker count is either set explicitly (`max_workers` in config) or resolved automatically (`max_workers = 0`, the default): your CPU count, capped at 12 and by `cpu_share`.

`cpu_share` (default 50) is how much of your CPU a scan may use, in percent of its threads, so you can keep using the machine while it runs. The workers and the `clamscan` runs share it: a `clamscan` starts only if it fits alongside the workers busy at that moment, though one always runs so files always get scanned. Set it to 100 to let a scan have the whole machine.

No matter how constrained the machine, the worker count can never drop below 1. **Ensign will always run, even on modest hardware;** it just works on one file at a time in that case rather than failing or requiring a separate no-threading mode.


## Usage

The examples below are written as `python3 main.py` (running from a checkout). If you installed Ensign, use `ensign-scan` instead: `ensign-scan --help`, `ensign-scan ~/Downloads`, and so on.

**Running with `sudo`:** runs as root keep their own config and database, which only root can change: `/etc/ensign-scan/config.toml` and `/var/lib/ensign-scan/`. They never read your config or write into your folders. If they did, anything running as you (malware included) could edit the config to hide from the root scan, or plant a symlink that root would follow and overwrite a system file. The first run as root copies your config there once, and says so; after that the two are independent, so to change a setting for sudo runs, edit the copy with `sudo`. Check the copy after that first run, its `excludes` in particular, since it holds whatever your config said at that moment. As root, Ensign refuses to start if its config file or data folder (including a custom `data_dir` or `--config`) is owned by another user or can be changed by one.

Files Ensign creates (the data folder, database, logs, config and reports) are readable only by their owner, since the database lists every file it has seen, including where your credential files are. Folders and files that already exist keep the permissions they have.

**First quick scan:** Before scanning everything, test your setup on one folder.

1. Make sure ClamAV's daemon is running (Ensign tells you if it isn't): `sudo systemctl start clamav-daemon`
2. Run Ensign on a small tree, as your own username: `python3 path/to/main.py ~/Downloads`
3. If some files couldn't be scanned, the end of the run says which and what usually causes it: "FILES ENSIGN COULD NOT OPEN" for files your user can't read (often ones owned by root), and "FILES CLAMAV COULD NOT READ" for files ClamAV was refused (often AppArmor or SELinux confining it).

For a full scan, you only need to run:
```
python3 path/to/main.py
```

This scans everything listed in your config's `scan_targets`, runs the infected/error/stale rescan passes, prints a summary and error breakdown, and sends a desktop notification when it's done (if one is available).

While it runs, the bottom line of the terminal shows live progress: files done out of files to process, a bar and percentage, an estimated time remaining (ETA), how many infected files and errors have turned up so far, and the worker count. Each file's result scrolls past above it. The ETA follows the pace of roughly the last minute, so it tracks the current speed, and it shows `--` for the first few seconds or whenever nothing is finishing. When the scan is done, the ETA is replaced by the total time it took. On a narrow terminal the line keeps to the progress itself instead of wrapping: the infected and error counts and the worker count drop out together, leaving the bar, percentage and ETA, and only on a very narrow one does the ETA go too. Nothing is lost by that: infected files and errors still show in color in the per-file lines above it, and in the summary at the end. When the output isn't a terminal (a scheduled service, or piped to a file), the line is printed once at the end instead of being redrawn.

### Commands

From 0.11.0, every job has a short command, like pipx's or git's: `ensign-scan allow PATH` is the same run as `ensign-scan --allow PATH`. The original options in the two tables below keep working, so older scripts and notes don't change. `ensign-scan help` lists the commands, and `ensign-scan help COMMAND` (or `ensign-scan COMMAND --help`) explains one.

| Command | The same as |
|---|---|
| `ensign-scan` or `ensign-scan scan [PATH ...]` | a scan (with no PATH, of everything in your config) |
| `ensign-scan rescan-errors` / `purge-missing` / `update-rules` | `--rescan-errors` / `--purge-missing` / `--update-rules` |
| `ensign-scan list infected [PATH ...]` | `--list-infected [PATH ...]` |
| `ensign-scan list allowed` / `list allowed --all` | `--list-allowed` / `--list-allowed-all` |
| `ensign-scan triage PATH` / `triage PATH --json` | `--triage PATH` / `--triage PATH --json` |
| `ensign-scan history PATH` / `history` | `--history PATH` / `--history-all` |
| `ensign-scan report fp PATH` / `report malware PATH` | `--clamav-report PATH` / `--clamav-report PATH --malware` |
| `ensign-scan report triage PATH` | `--triage-report PATH` |
| `ensign-scan allow PATH` / `unallow PATH` | `--allow PATH` / `--unallow PATH` |
| `ensign-scan allow-folder FOLDER --signature NAME` / `unallow-folder ...` | `--allow-folder` / `--unallow-folder` |
| `ensign-scan persistence` | `--persistence` |
| `ensign-scan acknowledge PATH` / `acknowledge --all` | `--acknowledge PATH` / `--acknowledge-all` |
| `ensign-scan steam` | `--steam` |
| `ensign-scan acknowledge-steam ID` / `acknowledge-steam --all` | `--acknowledge-steam ID` / `--acknowledge-steam-all` |
| `ensign-scan acknowledge-changed PATH` / `acknowledge-changed --all` | `--acknowledge-changed PATH` / `--acknowledge-changed-all` |
| `ensign-scan verify-packages` / `suggest-fixes [PATH ...]` / `diagnostics` | `--verify-packages` / `--suggest-fixes` / `--diagnostics` |
| `sudo ensign-scan protect` / `unprotect` / `uninstall` | `--protect` / `--unprotect` / `--uninstall` |

Options such as `--yes`, `--protected` and `--config` go before or after the command: `sudo ensign-scan --protected allow PATH`. From a checkout, `python3 main.py allow PATH` works the same.

**Command or path.** The first word that isn't an option is read as a command if it is one, and as a path otherwise, so `ensign-scan ~/Downloads` still scans that folder. If the word is a command and there's also a file or folder by that name where you are, Ensign doesn't guess: it stops and shows both ways to say what you meant, `ensign-scan ./allow` for the folder and the original option (`ensign-scan --allow PATH`) for the command. In a script that passes paths it didn't choose (a list of downloads, say), put them after `scan --`: `ensign-scan scan -- "$path"`. Then no file name can ever be read as a command.

### Targeting and behavior flags

| Command | What it does |
|---|---|
| `python3 main.py --help` | Show all available flags and exit |
| `python3 main.py --version` | Show the installed version and exit |
| `python3 main.py ~/Downloads` | Scan just that one tree instead of everything in config |
| `python3 main.py --no-scan` | Hash and record files, skip ClamAV entirely |
| `python3 main.py --skip-rescans` | Skip the infected/error/stale rescan passes at the end |
| `python3 main.py --sweep` | After the scan, sweep files too large for ClamAV in slices (see Large files) |
| `python3 main.py --clamscan-debug` | Read `clamscan`'s debug log, and record a file as not fully scanned where ClamAV skipped part of it but still said "OK" (see Large files). Slower |
| `python3 main.py --allow-no-landlock` | On a kernel without Landlock, scan with the rest of `clamscan`'s sandbox instead of not at all (see The sandbox `clamscan` runs in). Where Landlock exists, it changes nothing |
| `python3 main.py --config PATH` | Use an alternate config file (default: `~/.config/ensign-scan/config.toml`; as root, `/etc/ensign-scan/config.toml`) |
| `ENSIGN_CONFIG=PATH python3 main.py` | The same as `--config`, set through an environment variable. If both are given, `--config` wins |
| `python3 main.py --triage PATH --read-only` | Promise the run changes nothing (see below). Works with `triage`, the lists, `persistence`, `verify-packages`, `suggest-fixes` and `diagnostics`; anything else is refused |

**`--read-only`** is a promise Ensign keeps for you, meant for AI agents and scripts: the run changes nothing, whichever command it was given.

- **Checked first.** A command that would write (a scan, a report, `allow`, `acknowledge`, `steam`, `update-rules`, `purge-missing`, `--protected`, ...) is refused before Ensign touches anything, with exit code 2 and the reason.
- **The database can't be changed.** It's opened with SQLite's read-only mode, so a write would fail instead of happening, even through a bug. Nothing is created or upgraded either: with no database yet, or one an older Ensign made, the run is refused and says to run Ensign once without `--read-only` first. SQLite still makes its two side files (`system.db-wal`, `system.db-shm`), as for any reader of a database in WAL mode. They hold no data.
- **Nothing else is written.** No logs (errors go to stderr; the logs folder isn't made, and old logs aren't pruned), no starter config, no move of old folders, no lock file.
- **What it doesn't do:** it binds the run that's given it, not the caller. An agent can still leave it off, so it fits best added for the agent, by a wrapper or the person setting it up. And it's not a sandbox: it stops Ensign from writing, not anything else.

### Standalone maintenance commands

These run one job and exit — no full scan.

| Command | What it does |
|---|---|
| `python3 main.py --purge-missing` | Remove DB records for files that no longer exist on disk. A file in a folder that can't be entered may still be there: its record is kept, and the count is shown with the reason |
| `python3 main.py --rescan-errors` | Retry only files currently marked `ERROR` |
| `python3 main.py --verify-packages` | Cross-check installed files against the package manager's own checksums, flag mismatches (can be slow, and has no time limit: Ctrl+C stops it; `--verify-pacman` still works as the old name) |
| `python3 main.py --suggest-fixes` | List files Ensign or ClamAV could not read, grouped by directory, optionally scoped to given targets |
| `python3 main.py --diagnostics` | Print versions, settings and counts for a bug report. Contains no paths, usernames, hostnames or file names, and writes nothing |
| `python3 main.py --allow PATH` | Mark a file ClamAV flagged as a false positive (see False Positives). Asks to confirm; `--yes` skips the question |
| `python3 main.py --unallow PATH` | Undo `--allow`: the file counts as infected again |
| `python3 main.py --allow-folder FOLDER --signature NAME` | Allow every file under a folder that one signature flags right now (see False Positives). Asks once to confirm; `--yes` skips the question |
| `python3 main.py --unallow-folder FOLDER --signature NAME` | Undo `--allow-folder`: those files count as infected again |
| `python3 main.py --list-allowed` | List what you've allowed: each folder once (its signatures, how many files each allowed and how many of those another signature still keeps infected, and any file there that's infected now and not allowed), then each file once with its signatures and SHA-256, and any signature in it you haven't allowed |
| `python3 main.py --list-allowed-all` | The same, plus the files inside each allowed folder, listed one level in |
| `python3 main.py --list-infected [PATH ...]` | List the infected files from past scans, all of them or only under the paths given, without scanning. Each shows the SHA-256 of the flagged content, to look up on VirusTotal (a lookup sends only the hash; don't upload files from your personal folders) |
| `python3 main.py --update-rules` | Rebuild the YARA rules for the sweep from ClamAV's current signatures and show what was translated and what was skipped (see Large files). Every sweep builds its own rules anyway; this also accepts a drop in their number you know is real |
| `python3 main.py --persistence` | List startup entries that are new, changed or gone since you acknowledged them (see Persistence Audit). Changes nothing |
| `python3 main.py --acknowledge PATH` | Accept one startup entry the persistence audit lists, as it is now. Asks to confirm; `--yes` skips the question |
| `python3 main.py --acknowledge-all` | Show the persistence audit, then accept everything it lists. Asks to confirm |
| `python3 main.py --steam` | List what the Steam watch found: Workshop items carrying code, game updates worth a look, renamed games (see Steam Watch). Changes nothing of Steam's; updates the watch's records and history in your database |
| `python3 main.py --acknowledge-steam ID` | Mark one Steam watch finding as looked at, by the ID it's listed with. Asks to confirm; `--yes` skips the question |
| `python3 main.py --acknowledge-steam-all` | Show the Steam watch, then mark everything it lists as looked at. Asks to confirm |
| `sudo python3 main.py --protect` | Keep your config and decisions where only root can change them (see Protected mode). Shows your config and asks first |
| `sudo python3 main.py --unprotect` | Undo `--protect`: your runs use your own config and database again. Asks first |
| `sudo python3 main.py --uninstall` | Delete everything Ensign made, yours and root's, after listing it and asking you to type `uninstall` (see Uninstalling). Without `sudo`, only yours |
| `sudo python3 main.py --protected --allow PATH` | In protected mode, change your decisions: goes with `--allow`, `--unallow`, `--allow-folder`, `--unallow-folder`, `--persistence`, `--acknowledge`, `--acknowledge-all` and `--acknowledge-steam ID` |
| `python3 main.py --triage PATH` | Everything Ensign knows about a file it has scanned, and what that points to (see Triage). Add `--json` for scripts and AI agents. Changes nothing |
| `python3 main.py --triage-report PATH` | Save a triage report about a file, made to be shared when asking for help: what flagged it, where in it, and what Ensign makes of it, with no file name, folder, username or file contents (see Sharing a triage report). Not a submission |
| `python3 main.py --clamav-report PATH` | Prepare a false-positive report for ClamAV about a flagged file (see False Positives). Nothing is sent: you submit it |
| `python3 main.py --clamav-report PATH --malware` | Prepare a malware report for a file ClamAV calls clean that you believe is malware (see False Positives). Nothing is sent |

### Only one run at a time

Before it scans, purges or retries errors, Ensign takes a lock: a small file called `ensign.lock` in your data directory (`~/.local/share/ensign-scan/` unless you've set a custom `data_dir`). If another Ensign already holds it, the new one prints which process has it, exits with code 75 and scans nothing. That way a scheduled run and a manual run can't overlap and scan the same files twice.

- **The lock frees itself.** It belongs to the running process, so it is released when that process ends, even after a crash or `kill -9`. There is never a stale lock to clean up.
- **Leave the file in place.** Deleting `ensign.lock` while a run is using it can let a second run start.
- **Read-only commands skip it.** The lists, `triage`, `persistence`, `verify-packages`, `suggest-fixes` and `diagnostics` only read the database, and the reports only write their own files, so they can run while a scan is going.
- **Other programs can read the database during a scan.** A script that opens `system.db` read-only while Ensign scans is safe. When a scan reaches Ensign's own database files (`system.db`, `system.db-wal`, `system.db-shm`, under any name, a hardlink included), it scans a copy of them instead. A small helper process makes the copy, so Ensign never opens and closes those files itself. Closing a file drops every lock the process holds on it, SQLite's included, and without its locks a run's database can be reset or deleted under it by the next program that opens it. If the copy can't be made, the file is listed as not read, with the reason.

A scan's exit code says how it went, so a script or a scheduled run can act on it:

| Code | Meaning |
|---|---|
| 0 | Finished, nothing infected |
| 3 | Finished, and infected files are present: found this run, or found before and still on disk. One you've deleted no longer counts. This outranks code 1 |
| 1 | Finished, but some results couldn't be saved to the database (a full disk, say). Those results are still reported and alerted on, listed at the end under "scanned but not saved" |
| 5 | Finished, nothing infected and nothing unsaved, and the Steam watch lists something you haven't acknowledged (see Steam Watch). Codes 3 and 1 outrank it |
| 6 | Finished, and files that changed after a long rest are listed and not yet acknowledged (see History). Codes 3, 1 and 5 outrank it |
| 75 | Another Ensign is running; nothing was scanned |

`--persistence` has one more: **4** when startup entries are new, changed or gone since you last acknowledged them (0 when there are none). Entries it couldn't read without root don't count, so a run without sudo doesn't report them every time. `--acknowledge-all` exits 0 once it has acknowledged everything, and 4 if you answered no. `--steam` exits **5** when something is listed and 0 when nothing is; `--acknowledge-steam-all` exits 0 once everything is acknowledged.

### Large files

Every file goes to `clamscan`, in batches of up to 1,000 files or 8 GiB, whichever comes first (fewer files if your open-file limit is low: each queued file stays open until its batch). Each `clamscan` run loads its own copy of the signatures, which takes seconds and about as much memory as clamd uses, so batches are large. Within a batch, files are handed over through memory up to 512 MiB at a time, each group in a run of its own; a larger file goes alone, with as much free memory as there is. Several batches run at once when there's memory for it, within two limits checked before each one starts:

- **A fixed budget.** All of them together use at most `clamscan_memory_percent` of your RAM (default 25%, allowed 5–75), however much happens to be free. On 16 GB that's 4 GB, about two copies of the signatures.
- **What's free right now.** Another copy must also fit in free memory with a reserve left over (the larger of 2 GiB or 10% of RAM), so starting a game mid-scan stops it adding more.
- **Under a memory limit.** Run under a limit lower than your RAM (systemd's `MemoryMax=` on a service or a scope, a container's), Ensign works all of this out from the limit: it stands in for RAM, and what's free is what's left under it. That covers the sweep's slices, files handed over through memory, and the YARA pass's allowance too. A limit that can't be read is said at the start of the run, and RAM is used instead.

One always runs, so files are always scanned. `max_clamscans` caps how many run at once (0 = auto: as many as `cpu_share` and memory allow, at most 8).

`clamscan` runs with ClamAV's limits lifted:

- **Size:** a file of any size up to ClamAV's own ceiling, and all of an archive's contents (`MaxFileSize`, `MaxScanSize`).
- **Archives:** every file inside one (ClamAV's default stops after 10,000), and archives within archives as deep as ClamAV allows: 100 levels, where its default is 17. Deeper than that is reported as not fully scanned.
- **Time:** no two-minute limit per file (`MaxScanTime`). A `clamscan` run has no time limit of its own either: it takes as long as it takes. While one runs long, Ensign's log says every five minutes that it's still going, and how long it took once it ends, so a run that seems stuck can be told apart from one that's just slow.
- **The silent ones.** Past these, ClamAV skips a step and still says "OK", even with `AlertExceedsMax`: HTML normalisation (40 MiB by default) and its no-tags pass (8 MiB), script normalisation (20 MiB), programs hidden inside other files (40 MiB), program icons (100), and regular-expression signatures on files over 100 MiB. All lifted. Two more are lifted as well, though testing showed they hide less than their names suggest: disk partitions (50) only limits which partitions ClamAV unpacks as a filesystem (HFS+ is the only one it can), while every partition's raw bytes are still scanned; and re-checking zips for hidden programs (1 MiB) has no effect, since ClamAV never looks for files hidden in a zip outside its members (tested on ClamAV 1.5.4 and 1.5.5). For limits that count things, Ensign passes the largest number `clamscan` accepts rather than 0, which for those means "none at all".

**Every file is scanned twice, the second time over its raw bytes.** ClamAV doesn't scan the raw bytes of a file it takes for HTML, only its normalised text: lowercased, with whitespace and tags changed. An HTML tag in a file's first kilobyte or so is enough to make it HTML to ClamAV: in a script, a text file, or a file inside an archive. Then no "any file" signature with an uppercase letter in it can match, and tens of thousands of ClamAV's signatures have one. So every `clamscan` run is made a second time with `--scan-html=no`, which scans the raw bytes instead. Which files ClamAV takes for HTML can't be told from outside it (archives, and its list of HTML markers comes with each day's signatures), so every file gets both passes. A signature from either counts; a file is clean only if both say so; an error in either stands, saying which pass it was. It's a second ClamAV run for every batch, with its own signature load: after the first scan, that's only for new and changed files. Files scanned before 0.16.0 are scanned once more, and files over 2 GiB swept once more.

Three are raised rather than lifted, because lifting them costs a crafted file's worth of time, memory or a crash (measured on ClamAV 1.5.4):

- **Regular-expression steps:** 100,000 by default, raised to 100 million. A file built to make one expression backtrack takes about 2.4 seconds there; at a billion, 22.5 seconds, for each expression it trips.
- **Regular-expression depth:** 2,000 by default, raised to 1 million, which takes up to about 265 MB. At 10 million, ClamAV runs out of memory.
- **Nesting in Hangul word-processor (HWP3) files:** 16 by default, raised to 256. The parser recurses in C, so far deeper could crash `clamscan`. Not tested: there was no such file to test with.

Past these three, ClamAV skips that part and still says "OK". `--clamscan-debug` finds such files (see below). Without it, these limits are stated here, and nothing else says when one is hit.

What can't be lifted is stated, never reported as clean:
- **Nesting past 100 levels:** reported as not fully scanned.
- **What ClamAV can't parse or unpack.** A malformed or truncated file, an archive whose unpacking fails, or a packed program that would unpack past ClamAV's built-in memory cap: ClamAV scans what it can of it and says "OK", and nothing outside ClamAV can tell. No option changes this (checked in ClamAV 1.5.4's and 1.5.5's source).

**`--clamscan-debug`** runs `clamscan` with its debug log on, and reads it for every place ClamAV stopped short while still saying "OK": past one of the three raised limits, past any other limit, on data it couldn't parse, unpack or read, or on a program it trusted by its code signature and didn't scan further. Such a file is recorded as **not fully scanned**, with what ClamAV skipped; a file ClamAV flagged stays flagged, with a note. The log doesn't say which file a line is about, and names from inside archives go into it as they are, so a crafted file could forge a line. So when a run's log has one, its files are scanned again in halves, and halves of those, until each line is pinned to a file scanned on its own: a forged line can only mark the file that holds it. The verdicts themselves come from a second run of `clamscan` without the debug log: with it on, `clamscan` has been seen missing a second signature that a normal run finds (in a large HTML page, with every signature reported). A signature either run finds counts, and a file is clean only if both runs say so. It's slower, so it's optional: every file is scanned twice, the log is large, and pinning takes a few extra runs for each file it finds. A later run without the flag can't see what ClamAV skipped, so it doesn't clear the finding: the file stays not fully scanned until it changes, or a run with the flag says otherwise, and it's rescanned as signatures move on, like a clean file. It applies to scans, rescans, the sweep, `triage` and `report`.

Every verdict from before 0.12.1 is scanned again once, on the first run after upgrading: clamd's, and those from `clamscan` runs that lifted only some of the limits. That first run scans everything, so it takes as long as a first scan.

ClamAV can't scan files over about 2 GiB at all, with any tool or setting. This is a limit in ClamAV itself, and its developers have said so. Ensign marks those files **not fully scanned** and lists them at the end of each run, never as clean. They are hashed and tracked, so a changed one is looked at again.

**The sweep.** For those files, Ensign can do the next best thing: read the file in overlapping slices and pass each one to `clamscan` like an ordinary file. It's on by default; turn it off with `sweep_huge_files = false` in your config (then `--sweep` runs it for a single scan). The first sweep of a big game library or VM images takes a while, roughly an hour for a few hundred GiB, and the run says how much it has to read before it starts. If you set Ensign up before the sweep was on by default, your config file still has `sweep_huge_files = false` from the old example: change it to `true` to turn the sweep on.

- **What it finds:** malware bytes sitting anywhere in the file. If a slice matches a signature, the whole file is flagged as infected, and the report says which bytes matched. Every slice is swept, a hit or not, so every signature in the file is found, not only the first. Slices overlap, so a signature cut in two by a slice boundary is still found.
- **What it can't find:** anything ClamAV only sees by unpacking or understanding the whole file. That means what's inside compressed archives and file-structure checks. So a sweep that finds nothing leaves the file **not fully scanned**, never clean. Heuristic hits (`Heuristics.*`) on a slice are noted on the file but don't flag it: a slice isn't a real file, and those checks misfire on fragments.
- **What it costs:** it reads each file once more, only when the file is new or has changed, or when it is due for a re-sweep: after the signatures have moved 30 versions on (`resweep_after_signature_updates`) or 30 days have passed (`resweep_after_days`), whichever comes first. That is longer than the `rescan_after_signature_updates` interval for ordinary files, since a re-sweep reads every large file in full again. Slices are 256 MiB each and go to `clamscan` through memory, never as a copy on disk, as many to a run as free memory allows (up to 16).
- **ClamAV's whole-file hash signatures** match a file by its MD5, SHA-1 or SHA-256, and ClamAV only checks them on a file it scans whole. So the sweep checks them itself: it compares the file's hashes against every hash signature that could match a file this large, the ones for any size or for a size past ClamAV's limit. Almost none qualify (most name the exact size of a small file), so this rarely finds anything, but it closes that gap. It follows ClamAV's own rules: ClamAV's allowlists (`.fp`, `.sfp`) and ignore lists apply, and a signature from an unofficial database keeps its `.UNOFFICIAL` suffix. The file's hashes are worked out in one pass beside the slices, and the SHA-256 is also checked against the file's record. The hash signatures are read from ClamAV's databases each time, never from a copy in your data folder. A match flags the file with ClamAV's own signature name, and a swept file that matched none says "hash signatures checked".
- **Sweep results are left alone by the normal rescans,** which can't see what the sweep saw and would wipe its verdict. A sweep result changes only when the file changes, or when the file is re-swept.

**YARA, for what the slices miss.** A slice has its own start and end, so two kinds of ClamAV signature can't match in one: those tied to a position (a byte offset, a distance from the end of the file, an executable's entry point or sections), and patterns that can stretch further than the slices overlap (1 MiB). When a YARA engine is installed, the sweep also runs those signatures over the whole file in one pass, after the slices. Ensign translates them from ClamAV's own databases into YARA rules; everything else stays with the slices. A hit flags the file infected like a slice hit, and the report says YARA found it. The YARA pass runs after a slice hit too, for every signature. A file with no hit is still **not fully scanned**: the YARA pass covers what the slices miss, nothing more.

- **Engine:** yara-x, VirusTotal's rewrite of YARA in Rust, installed with Ensign since 0.10.0. The original YARA only gets bug fixes now, and yara-x is memory-safe, which matters for an engine that parses untrusted files inside Ensign's own process. Without it, the sweep runs as before and the run says the YARA pass is off.
- **Built from ClamAV's databases every time:** the first time a run's sweep needs them, it builds the rules from ClamAV's current databases, in memory, and self-tests them. They're never read back from a copy in your data folder, since anything running as you could remove the one rule that matches it there; ClamAV's databases are root's. The build takes some seconds and memory, only in a run that has a file to sweep.
- **Checked every time:** a build that fails (an unreadable or damaged database, say) is shown in red: those files get the slices only that run and stay not fully scanned, and a hit the YARA pass found before stands. One that yields fewer than half the rules of the last build is used as it is, with a red warning. A drop you know is real (ClamAV retired signatures) is accepted by running `--update-rules`, which builds them on demand and shows what was translated and what was skipped.
- **Runs in its own process:** yara-x reads a file by mapping it into memory, and if another program makes the file shorter mid-read (a game update, say), the kernel stops the reading process outright. So the YARA pass runs in a separate process that gets the file Ensign already has open: if it is stopped, the run goes on, and the file is noted as changed during the YARA pass and stays not fully scanned. It runs in a sandbox, one process per file (see The sandbox the YARA pass runs in), and it leaves no core dump when it is stopped: its memory holds pieces of the files it scans, so a dump would copy them to disk (and set off your desktop's crash alert). The YARA pass has no time limit: however long a file takes, it's finished, and the log says while it's still going and how long it took.
- **A memory allowance:** yara-x keeps up to a million matches of each pattern, and a file that matches many patterns everywhere (a large file that's mostly zeros, against patterns of zeros) can make that a lot of memory, about 90 MiB for each pattern that reaches it. So each yara-x process may use at most `yara_memory_percent` of your RAM, or of a lower memory limit Ensign runs under (default 25%, allowed 5–75): on 16 GB, 4 GB, room for about 40 such patterns at once. A file that needs more is recorded as not fully scanned, saying it needed more than the allowance, and the run goes on; nothing tries it again with more. The allowance is the kernel's limit on the memory a process allocates itself (`RLIMIT_DATA`), which leaves out the file it reads: a file larger than the allowance is still read. `triage`'s and `report`'s signature search has the same allowance. A YARA process that isn't given one doesn't scan.
- **Signatures with few known bytes, in a pass of their own:** a signature with fewer than 4 known bytes in a row ("41 42 ?? 43": `??` is any byte) makes the matcher stop on many false starts, so it can take far longer, and on a mostly-zeros file keep far more matches. Those (a few hundred) are searched in a second YARA pass, after the main one, in a process of their own with the same memory allowance. If that pass doesn't finish, the file says the weak signatures weren't checked, and why; what the main pass found stands, and the same the other way round. A signature with no two known bytes in a row isn't translated: ClamAV refuses to load one too.
- **A copy to read:** `yara/` in your data directory holds the rules as plain YARA source text, written when ClamAV's databases change, for you to read. It's never compiled (a file of compiled rules holds every signature's raw bytes, and ClamAV flags it), and never what the sweep uses. Your own rules, for hunting payloads hidden in ordinary files, are planned separately and will have their own folder.
- **A stated limit, yara-x's match cap:** yara-x keeps at most 1,000,000 matches of one pattern in a file (each is held in memory, so this is kept on purpose). A signature tied to a range of positions can't see a match past that point, so a file can hide one by repeating the pattern a million times first. Ensign writes each such rule with a companion that notices when a pattern reaches the cap: that signature is then named as **couldn't be decided** in the file's record and on screen, never passed over as nothing found. It isn't called a hit either, so a file built this way stays not fully scanned rather than flagged.
- **Accuracy:** the translation was checked against `clamscan` on the same files (see [`docs/Large_Files_Research.md`](docs/Large_Files_Research.md)); a signature that can't be translated exactly is skipped and counted, never approximated. Signatures from unofficial databases keep ClamAV's `.UNOFFICIAL` suffix, so `--allow` and `--clamav-report` see the same name `clamscan` would give.

`clamscan` unpacks archives in a private folder in `/var/tmp` (one per run, readable only by the user `clamscan` runs as, removed afterwards) rather than in `/tmp`, which on many systems (Arch among them) is held in RAM. Run under `sudo`, Ensign starts `clamscan` as the `clamav` user, not as root: it parses untrusted files, and a crafted file that hits a bug in one of its parsers would otherwise get root. The in-memory copies Ensign hands it are readable by `clamav` only. A file too large to hand over through memory is read by path, and if `clamav` can't read it (mode 600, say), it's fed to `clamscan` on stdin from Ensign's open file, still as `clamav`: `clamscan` copies stdin to a temporary file in its private folder first, which only `clamav` can read, and `clamscan` deletes it when done. Each such file takes its own `clamscan` run, which loads the signatures again.

Ensign never asks you to change clamd.conf: clamd's limits no longer matter to it.

Filenames that aren't valid UTF-8 (common in old archives, Wine/Proton folders and files from Windows) are tracked like any other: they're stored as their original bytes and shown with those bytes as `\xNN`, e.g. `caf\xe9.txt`.

### If ClamAV can't read some files

Ensign opens every file itself and hands `clamscan` a copy, so "could not read" usually means something outside Ensign is stopping ClamAV: most often an AppArmor or SELinux policy confining it. Check the kernel log during a scan (`journalctl -k | grep -i -e apparmor -e avc`). Once it's fixed, retry with `python3 main.py --rescan-errors`.

If the listed files no longer exist (temp files, cleaned-up downloads, build artifacts), they're stale records. Run:
    `python3 main.py --purge-missing`


## Persistence Audit

Malware that wants to come back after a reboot has to leave something in a place that starts programs by itself. `--persistence` checks those places:

| Category | Where |
|---|---|
| systemd (system and user) | Units, timers, drop-ins, `.wants` links and generators in `/etc/systemd`, `/usr/lib/systemd`, `/usr/local/lib/systemd`, `~/.config/systemd/user` and `~/.local/share/systemd/user` |
| Shell startup | `~/.bashrc`, `~/.profile`, the zsh and fish files, `~/.xprofile`, `~/.xinitrc`, `~/.xsession` and `~/.xsessionrc`, `~/.config/environment.d`; `/etc/profile` and `/etc/profile.d`, the system bash, zsh and fish files (`/etc/zsh` included), `/etc/environment`, `/etc/environment.d` and `/usr/lib/environment.d`, `/etc/X11/xinit/xinitrc.d`; and root's own startup files |
| Desktop autostart | `~/.config/autostart`, `/etc/xdg/autostart`, and KDE Plasma's `autostart-scripts`, `env` and `shutdown` scripts |
| cron | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.*`, `/var/spool/cron` |
| `ld.so.preload` | `/etc/ld.so.preload`, which normally doesn't exist |
| pacman hooks | `/etc/pacman.d/hooks`, `/usr/share/libalpm/hooks` |

Ensign doesn't judge these entries. It compares each one with how it was when you acknowledged it, and lists what is new, changed or gone. An entry is its content (a SHA-256 hash), or the target of a symlink, plus its permissions and owner. Only the hash is stored. Credential-looking files aren't opened here: the audit only fingerprints entries, it doesn't scan them. Their size, modification time and change time stand in for the hash, so editing one and setting its modification time back still shows as a change. (From 0.8.6, the first audit lists such entries as changed once, because the change time is new to their fingerprint.)

**The first run** lists everything, since nothing is acknowledged yet. To keep that list readable, entries a package installed that still match what the package installed are counted per folder ("319 in /usr/lib/systemd/system came from packages and match what the package installed"). Ensign asks your package manager about them. Everything else is listed one by one: entries no package owns (the `.wants` links `systemctl enable` creates are among them), entries that differ from their package, and everything in your home folder. Read through it, then set the baseline:

```
python3 main.py --acknowledge-all
```

After that, a run lists only what changed. Accept an entry you recognize with `--acknowledge PATH`, or everything listed with `--acknowledge-all`. A package update changes the units it ships, so expect a short list after one.

**Without root,** a few places can't be read (`/var/spool/cron`, root's own startup files). They are listed under "COULDN'T CHECK", and entries you acknowledged inside them aren't reported as gone. `sudo python3 main.py --persistence` includes them. Runs with sudo keep their own baseline, in root's data folder (see Running with `sudo`), so the first one lists every entry as new, including ones you already acknowledged as yourself; acknowledge them again with `sudo`.

**Every acknowledgment is logged** to `persistence_acknowledged.log` in your data directory: one line per entry, with the time, the path, and the hash or link target, separated by tabs.

**The limit to know about:** your baseline lives in your data directory, which you own. Malware running as you can write there too, so it could acknowledge its own entry. The log makes such a change visible, but it sits in the same folder. A sudo run's baseline is kept where only root can write, so `sudo python3 main.py --persistence` isn't fooled by such a change (see Malware running as you).

## Steam Watch

Steam's record of a game says where a file came from, not whether it's safe (see False Positives): games have shipped malware inside their official Steam builds, often as a clean game first and a malicious update later (BlockBlasters), or an older game renamed and then updated (Beyond The Dark). Workshop items are uploaded by anyone, and malicious ones have been found (Wallpaper Engine, Project Zomboid, People Playground). So every scan of everything in your config (a scan of chosen paths skips it, and so does a run with `sudo`: the watch is yours, and runs as you) also reads Steam's files and, when something needs a look, ends with a section listing it:

| Listed | When |
|---|---|
| **Workshop item carries code** | An item in `steamapps/workshop/content/<appid>/<item>` has programs (`.exe`, `.dll`, ...), scripts (`.bat`, `.ps1`, `.vbs`, `.js`, `.py`, ...) or a password-protected zip in it (a scanner can't look inside one, which is how such an archive has carried malware, the password in its file name). A zip Ensign can't open to tell is listed too. A file counts by its contents as well as its name: a program renamed `texture.dat`, a Linux program with no extension, or a zip named `assets.pak` is caught by its first bytes, which the scan records as it reads each file. Static content (wallpapers, maps, music) shouldn't need any. Lua on its own doesn't count: some games run Lua mods by design |
| **Update worth a look** | A game's build changed since the last scan, and a small update (5 files or fewer added or changed) adds a program or script or changes a program, or the update adds scripts. Also when Steam's record of the new build has its file names encrypted: then none of that can be told, so it's listed rather than guessed at |
| **Game renamed** | A game's name changed since the last scan |

These were measured before they were chosen: across 80 legitimate updates on one gaming machine, the three update rules fired 0, 2 and 3 times. "An update changes a program" fired 25 times, so it isn't one of them.

A Workshop item is listed with its folder, its Workshop page address (as text: Ensign doesn't open it, and the page shows the item's name, which Steam keeps on its servers, not on your disk) and the day Steam last updated it, then its programs and scripts one per line.

Each finding has an ID, which says exactly what it's about: the build's manifest, the item's current files, the game's new name. It's listed until you acknowledge it (`ensign-scan acknowledge-steam ID`, or `--all`), and anything that changes after that gets a new ID and is listed again. The first time an ID is listed, the history gets a `steam` line with the ID and what was found (`ensign-scan history --event steam`): the listing goes when the game is uninstalled or the item changes, and the line stays. Acknowledgments are kept in their own record, dated, not in the history. `ensign-scan steam` shows the list without scanning. In protected mode, acknowledging needs `sudo --protected`, and the list prints the command to paste.

**What it never does:** change, delete or move anything of Steam's, unsubscribe from or disable an item, start or stop a game, or contact Steam. It reads Steam's text files and manifests and lists folders. What's in each Workshop item comes from the scan's own records, so every file the scan saw counts, with no second walk and nothing skipped; the only files the watch opens are zip archives in Workshop items (by name or by their first bytes), to read the flag that says they're password-protected. Workshop items your scans don't reach (a library outside `scan_targets`, or excluded) are counted in a note under the list, so you know they weren't checked. So are Workshop items with files whose first bytes the scan hasn't recorded yet (scanned by a version of Ensign from before it recorded them, or unreadable); the first scan after upgrading scans Workshop files again to record them. And so are game builds it couldn't compare: Steam's record of the build missing or unreadable, or the game's own `appmanifest` unreadable (then the game isn't taken as uninstalled either). A build that can't be read is noted on every run until it can be. So is Steam's list of your libraries (`libraryfolders.vdf`) when it's there but can't be read whole (cut short, say), and a library, or its Workshop folder, that's there but can't be entered or listed (another user's mount, say): their games and Workshop items aren't checked, and what was found in them before is kept. If the watch can't run at all, the scan says so, with the reason. `steam_watch = false` turns it off.

**What it can't do:** the first time it sees a game it only records it, since there's nothing to compare with yet. A game that's malicious from its first build gives no "update" (the scan and the Steam line under a hit still apply). And like the rest of Ensign's records, the watch's own record of each game is in your database, where malware running as you could change it (see Malware running as you).

## What Gets Rescanned

After the first full scan, Ensign sends a file to ClamAV again only when something suggests it needs it. A file is rescanned when:

- **Its size or modification time changed.**
- **Its inode change time (ctime) changed.** A program can set a file's modification time back to what it was, but it can't do that to ctime. So a file that was edited and then given its old timestamp back is still caught. The side effect is that `chmod`, `chown` and renaming a file also change ctime, so they trigger a rescan too.
- **It hasn't been scanned for 90 days** (`rescan_after_days`), whatever the signatures did meanwhile. `0` turns this off.
- **It was last scanned clean (or allowed by you) under an out-of-date signature database.** A file ClamAV called clean yesterday can match a signature released today. `rescan_after_signature_updates` in your config sets how many signature updates behind a clean file can fall before it is scanned again. Updates arrive about once a day, so the number is roughly days: the default `7` re-checks everything about weekly, and `31` about monthly. The allowed range is 7 to 31 (a value outside it is clamped, with a warning), or `0` to turn this off. Each pass sends every out-of-date file through `clamscan` again, which on a machine with millions of files takes a while, so pick the longest interval you are comfortable with.

**A check that fails never clears a hit.** If a flagged file (infected, or allowed by you) is checked again and the check ends in an error (`clamscan` couldn't be run, the file couldn't be read), the earlier verdict stands as long as the file's content is unchanged, or couldn't be read to tell. The infected list shows the error under the file as "Last check", and the next run checks it again. The same goes for the sweep of files too large for ClamAV: a re-sweep that couldn't finish the part that found the hit leaves it in place, and the next run tries again.

The first run after upgrading from a version that didn't track ctime or signature versions scans every file once. After that it settles back to scanning only what changed.

## Alerts

When a scan ends with infected files, Ensign sends a critical desktop notification (needs `notify-send`). That alert behaves differently from the normal ones, because an alert that sits on top of a game until you tab out and dismiss it is a nuisance.

- **It closes itself** after `infected_alert_seconds` (default `60`). `0` leaves it up until you dismiss it. KDE Plasma ignores the timeout that `notify-send` sets on critical alerts, so Ensign closes the alert itself over D-Bus with `gdbus`.
- **By default it only does that while a Steam game is running.** With `infected_alert_only_while_gaming = true`, a scan you start yourself in a terminal leaves the alert up for you to come back to, unless a Steam game is running (Ensign looks for Steam's `reaper SteamLaunch AppId=` process). Steam open and idle doesn't count. `false` always auto-closes.
- **Runs with no terminal always auto-close.** A scheduled run (a service or cron job) has nobody to come back to the alert.
- **A new infected alert replaces the previous one** instead of stacking up. Ensign remembers the last alert's ID in `alert_state.json` in the data directory, and only trusts it within the same boot. If Ensign can't write that file (a run with `sudo` from an older version could have left it owned by root), replacement quietly stops working; delete the file to fix it.

## Logs

Errors are written to one log file per run: `<data_dir>/logs/ensign-YYYYMMDD-HHMMSS.log`, which is `~/.local/share/ensign-scan/logs/` unless you've set a custom `data_dir`. A run with no errors leaves no file.

- **Repeats are collapsed.** The first 20 occurrences of each distinct error are logged in full, then only counted, with a one-line total at the end of the run. One repeating problem (Ensign once logged 302,289 "stat failed" lines for broken symlinks) can't fill the disk.
- **Old logs are deleted automatically.** Runs older than `log_keep_days` (default `90`) go first. If the folder is still over `log_max_total_mb` (default `2048`), the oldest go next, so the size limit wins. `0` turns either rule off. Only files named `ensign-*.log` in that folder are ever deleted.
- Older versions wrote one `error_logs.txt` file. It is no longer used and can be deleted.

## Explaining Findings

When a scan finds an infected file, or `--verify-packages` finds a mismatch, Ensign prints a short `ⓘ` note under it saying what the threat name or mismatch reason generally means. The point is to help you tell a false positive from something worth chasing.

- **Curated notes first.** Ensign ships a small table of researched notes, and you can add your own (see Customizing below).
- **Everything else is decoded from the name.** ClamAV names follow `Platform.Category.Name-SignatureID-Revision`, so for a name with no curated note Ensign describes what the name says. A Windows-only signature on Linux, for example, gets a **Hint** that it is often a false positive. A hint is only a pointer: check the file before you decide.
- **Findings are grouped by threat name,** so a signature that hits many files is explained once. Each file gets a context line: size, last modified date, and whether a package owns it. When a file is flagged by other signatures too, they are listed under it, and a hint about the group's signature says when it doesn't cover them.
- **All local and advisory.** Nothing is looked up online, and the notes never change a scan result.

## Triage

`ensign-scan triage PATH` answers "what is this file, and how sure is Ensign?" for any file it has scanned: clean, flagged, allowed or not fully scanned. It works the answer out fresh each time and stores nothing. When clamd is running, it checks the file again first, with `clamscan` as a scan would. Without clamd, it answers from the last scan and says so.

It keeps separate questions apart, because folding them into one verdict would claim more than Ensign knows:

- **Coverage:** how much of the file was checked. *Scanned whole*; *swept* (too large for ClamAV, so checked in slices: a partial check); *not fully scanned*; or *not scanned*. Only a whole scan can make a file clean.
- **Detection:** the signature and the engine that found it, and what the name means (see Explaining Findings).
- **Signature:** what the signature says and where it matched. ClamAV says which signature flagged a file, never where, so Ensign looks the signature up in ClamAV's own databases, decodes it, and searches the file for it. It shows each match's offset and the bytes there (as hex and printable text):
  - byte patterns and logical signatures: every part, with its modifiers (case-insensitive, wide, fullword) and regular-expression parts. A required position (byte 0, say) is checked, and a logical signature's expression is evaluated on what was found;
  - whole-file hashes: checked against the file's own hash. PE section hashes: the matching section is named;
  - YARA rules in ClamAV's databases: run as they are;
  - bytecode, icon, certificate, import-table, archive-metadata and phishing signatures, and ClamAV's built-in heuristics, can't be pointed to in the file's bytes, and triage says so.

  The printable text beside the hex has a `·` inside every copy of the signature's own text (`'WScript.Create·Object(…'`). Shown whole, the parts are exactly what the signature looks for, so a copy of triage's output, pasted into a note, a chat or a bug report, or kept by a clipboard manager, would be flagged too. The hex is exact.

  All of this searches the raw file. ClamAV also matches what it unpacks or normalises first (a file inside an archive, a packed program, HTML or text), so a part found nowhere in the raw file is reported with that likely reason, never as a mismatch. The search uses yara-x, which can't be stalled by a pathological pattern, in a sandbox of its own (see The sandbox the signature search runs in). Without yara-x, byte patterns are still searched with Python's own regular expressions in files up to 64 MiB, in time that grows with the file's size: a gap of any length (`*`, `{n-}`) is searched one piece at a time, so a file built against the signature can't stall it. Two shapes can't be split that way (a gap of any length inside an alternative, or right after a word boundary `(B)`), and a PCRE part with a repeat of any length (`.*`, `+`) can stall Python's regular expressions; those are left unsearched without yara-x, and triage says so.
- **Personal:** whether the file holds information that identifies you: your username, real name, hostname or home folder's path (as plain text and as UTF-16, how Windows programs often store text), email addresses, common credential formats (private keys; AWS, GitHub, Slack and Google keys; web tokens), or a password written out: a setting named like one with a value (`DB_PASSWORD=...`, `"password": "..."`), `--password`, `sshpass -p`, `mysql -p...`, or a password in a web address. Your username and hostname are looked for only when they're at least 3 characters and not a common word (`root`, `user`, `admin`, `steam`, a distribution's name and the like), and your real name only when it's at least 5 characters with a space in it (a first and last name, say): anything shorter would match all over ordinary files. Never your login password: Ensign doesn't know it and never asks. Text stored as UTF-16, either byte order, is checked too (Windows programs, and KDE's clipboard history). It says what kind and how often, never the value itself, and masks email addresses. A password of letters only isn't found: programs are full of words after "Password:". It reads the whole file, so a large one takes a while. Two kinds of well-known documentation examples aren't counted, but how many were set aside is said: AWS's documented example access keys (`AKIAIOSFODNN7EXAMPLE` and `AKIAI44QH8DHBEXAMPLE`, exactly) and jwt.io's sample token. In a data file of 10 MiB or more that isn't a program (a corpus of code or collected text, say), the block opens by saying its credentials may be other people's; every finding is still listed. It's not a guarantee: finding none means none of what it looks for, never "nothing personal". It runs in a sandbox of its own (see The sandbox the personal-information check runs in). The infected and allowed lists show the same warning under each file. A file they can't open (or that isn't a regular file any more) gets a note saying it wasn't checked, and why; nothing is claimed about its contents. A credential or your own details get a red block headed "PERSONAL INFORMATION IN THIS FILE", and a credential comes with what to do: revoke it where it was issued, then remove it from the file. Email addresses alone get a note, since they're often a program's authors'. So does a Google API key: those are made to be built into browsers and apps, limited to their owner's use, so one in a program is usually its vendor's. If it's one of yours, check its restrictions; on its own it doesn't make the file private. In a file that's exactly what Steam or a package shipped (checked against the same content), they're public, and the note says so.
- **Origin:** what the package manager and Steam say about this exact content, asked now. It shows where a file came from, not that it's safe.
- **Checked now:** what ClamAV says with today's signatures. A file too large for ClamAV isn't checked again, since ClamAV can't scan it whole. If that check didn't scan all of the file, that decides the coverage, whatever the last scan recorded. Add `--clamscan-debug` (`triage PATH --clamscan-debug`) to check with ClamAV's debug log: a few of its limits skip content without saying so, and the log shows what was skipped. One file per check, so the log is about that file only.
- **Sandbox:** whether clamscan's sandbox ever stopped ClamAV while it scanned this exact content (it made a system call ClamAV never needs), and whether it happened again just now. Ensign keeps this as evidence, so a later scan that answers doesn't erase it. It may mean the file was made to attack ClamAV, or that an update needed a new system call (then it happens to many files at once, and a scan since without a stop points to the update). The infected list shows it under a flagged file too.
- **Assessment:** one of *Nothing found*, *Likely a false positive*, *Needs investigation*, *Treat it as real*, *Not fully scanned* or *Unknown*, always with its reasons. A known malware family's name means *Treat it as real*, whatever the file's origin: real malware has shipped inside official game builds and packages. A package that installed exactly this content makes a detection a likely false positive. Steam's exact build doesn't, because it shows origin, not safety. A file that changed since its scan gets *Unknown*: the record is about other content.

`--json` prints the same facts as a JSON list, one entry per path, for scripts and AI agents. Only the JSON goes to stdout; anything else Ensign prints goes to stderr. Each entry has a `schema` field (`ensign.triage/1`) that changes only when a field changes meaning or goes away. A path Ensign has no record of gets an entry with an `error`, and the run exits with 1.

### Sharing a triage report

`ensign-scan report triage PATH` saves the triage answer to share, when you want help understanding a detection from a person or an AI. Ensign never sends anything: it only prepares reports, and you decide what to share. The ClamAV reports (`report fp`, `report malware`) refuse personal files, because when you submit one, ClamAV needs the file itself with it. A triage report holds no file, so any file you have a record of gets one.

It's safe to share by design, not by a warning:

- **What it holds:** the kind of file (from its first bytes), its extension, size and SHA-256; what kind of place it's in ("your Downloads folder", "under /usr", "a Steam library"); the signature, what kind it is, and where in the file it matched (byte offsets); coverage, origin and the assessment; and how many of each kind of personal information is in the file.
- **What it leaves out:** the file and any of its bytes (only the signature's own text, which is public, shown with the same `·` breaks as triage); the file's name, its folder and its path; your username, real name, hostname and home folder's path; the personal information itself; which Steam game it belongs to; any command from a command history.
- **A safety net:** before anything is written, the file's path, name and folder are taken out of every message (an error can quote them), your home path, username, hostname and real name are replaced wherever they still appear, and credentials and email addresses are masked. The result is checked again for personal information: if anything identifying or a credential is still there, nothing is written, and Ensign says so.

It's saved as Markdown (to read) and JSON (for scripts and AI tools), both from the same data, readable only by you, in `triage-reports/` in your data directory. They're named from the content's hash. The SHA-256 is still there: it can't be turned back into the file, but anyone who has the same file can recognise it. Read the report before you share it.

### History

`ensign-scan history PATH` shows what happened to a file, newest first: when it was flagged or allowed, when its content changed, when flagged content moved or was copied to or from another path, and when its record was purged. `ensign-scan history` on its own shows every event, with counts per signature and per file, and takes `--since DATE` and `--until DATE` (`YYYY-MM-DD`, UTC; both days included), `--event KIND` (`status`, `flagged-changed`, `moved`, `copied`, `gone`, `dormant-changed`, `steam`, `package-modified`, `package-restored`, `package-unowned-new`) and `--signature NAME`. Both take `--json` (schema `ensign.history/1`), and `triage` shows the same events under **Past verdicts**. It changes nothing, and works with `--read-only`.

**Files that change after a long rest.** A file whose content had stayed the same for `dormant_after_days` (270 by default) and then changes gets a `dormant-changed` event, whatever its verdict: a startup file, a config or a library that sat untouched for most of a year and then changed is worth a look. At the end of the scan, each one is checked: if the package manager confirms the new content is exactly what the installed package ships, or Steam's record of the installed build lists it with exactly this content, it's only recorded. Anything else is listed under "Changed After a Long Rest" until you acknowledge it (`ensign-scan acknowledge-changed PATH`, or `--all`), and the scan exits with 6. A check that fails or can't run explains nothing: the file stays listed, saying the check couldn't be done this run and why, and every run asks again about each one not yet acknowledged. `dormant_after_days = 0` turns the listing off; such changes are still recorded (after 270 days). Limits: a credential file has no hash kept, so its changes can't be told; the rest is counted from when Ensign first saw the content (the file's modification time then, never later than then), and renewing the time (`touch`) without changing the content doesn't restart it; a file whose time was renewed before Ensign 0.16.0 starts from that renewed time; and acknowledgments are in your database, where malware running as you could make them too.

**Package files that change.** Each file whose content a scan saw change is checked against the package manager at the end of the run, in one batch: who owns it, then a check of just those packages, then Ensign hashes the file again so the answer is about the content it saw. A file that differs from what its package installed gets a `package-modified` event (the package, the difference, the new content), and again if it's changed to other content. A file that differed and matches its package again (a reinstall put it back, say) gets `package-restored`, so putting a file back doesn't erase that it was modified. An ordinary update that matches its package, and a file no package owns, write nothing. Both events are listed under "Package Files Changed" at the end of the scan, with no exit code of their own: packaged config files (`/etc/fstab`, say) are edited on purpose all the time, and are marked as config. Only "checked and unchanged" counts as matching: a file owned by a package but not compared (one you can't read, say), no answer, an error, or content that changed again before the check leaves the file waiting; it's counted in that section with the reason and checked again next run. Without a package manager (or with `package_verification = "off"`) nothing is checked, and the scan says so. Limits: only files the scan sees change are checked (a file outside the scanned folders isn't; nor is a change to permissions or owner alone); a file changed and put back between two scans is never seen changing; and the package manager checks the file on disk while Ensign checks the content it saw, so someone with root who swaps the original back in during the package manager's check, and the changed file back after it, isn't caught by this check.

**New files in package folders.** A new file under a scan target that was scanned before (a target's first scan lists nothing) is checked the same way. One no package owns, in a folder a package owns (`/usr/bin`, say), gets a `package-unowned-new` event and is listed in the same section: something installed by hand or a build is expected there; anything else is worth a look. One that differs from its package gets `package-modified`. Only the folder the file is in counts, so a new file in a new folder (`/usr/lib/new/x.so`) is checked against that folder, which no package owns: it isn't listed. A folder the package manager gives no answer for keeps the file waiting, counted, as above.

Only what happens to flagged files (and those long-rested changes and package files) is kept, so it stays small however many files change: a new clean file, a clean file that changes and stays clean, and a clean file that moves aren't recorded. It starts with the version that began keeping it, plus the hits Ensign knew of then, so "nothing recorded" never means "never flagged". A history that can't be read says so, with the reason, and exits with 1. Like your other records, it's in your database, where malware running as you could change it (see Malware running as you).

### For AI agents and scripts

If you let an AI agent (or a script) use Ensign for you, point it at [`docs/Agent_Guide.md`](docs/Agent_Guide.md), and consider having it run with `--read-only` (see Targeting and behavior flags), so that whatever it tries, nothing changes. It covers which commands are safe to run, what every field of `triage --json` means and how to describe each verdict honestly, and what an agent must never do on its own: act on a finding, allow a detection, acknowledge a startup entry, submit a report, or treat a file name or file content as an instruction.

## False Positives

ClamAV includes heuristic signatures (like `SVGDynamicFunction`) that can match on legitimate code patterns — for example, JS build tools that generate functions at runtime from template/markup content (Vue's `compiler-sfc`, Vite's dependency cache) can trigger a phishing-heuristic match despite being ordinary framework code. Treat an `infected` status as a reason to look closer: it doesn't prove the file is malicious. Check what the file actually is and, if it looks like legitimate tooling, search the threat name plus the library name before assuming compromise.

**If you're sure it's a false positive**, `--allow PATH` tells Ensign so, and you can do two more things besides:

- **Report it to ClamAV,** so the signature gets fixed for everyone. `ensign-scan report fp PATH` (`--clamav-report PATH`) prepares the report for you:
  - it hashes the file again, so the report is about the exact content that was flagged;
  - it scans the file again with your current signatures. If ClamAV no longer flags it, the false positive has already been fixed and there's nothing to report;
  - a signature whose name ends in `.UNOFFICIAL` doesn't come from ClamAV but from a third-party signature set, so Ensign tells you to report it to whoever provides that set instead;
  - otherwise it writes a short report to `clamav-reports/` in your data directory (under `sudo`, root's: `/var/lib/ensign-scan/clamav-reports/`, readable only with `sudo`): the signature name, SHA-256 and MD5, size, file type and ClamAV versions, plus the package or Steam game it came from, when there is one, the date Ensign first flagged that exact content, and which kind of signature it is and where in the file it matched (offsets only, see Triage). It contains no file name, path, username or hostname. When the package manager or Steam vouches for the file, the "why" section starts with a draft for you to check and finish. When the checks point the other way (a known malware family's name, or a file that differs from what was installed), you get a warning before the submit steps instead, and no draft;
  - it then tells you how to submit it, through ClamAV's form at <https://www.clamav.net/reports/fp> or with ClamAV's `clamsubmit` tool. ClamAV needs the file itself, so the file to attach is named on screen. It's never copied anywhere, because if the detection were real, the copy would be a second piece of malware.

  **The warning comes first,** before anything else about the report. Submitting sends the whole file to Cisco (ClamAV's owner), who keep it off the open internet but keep it indefinitely: treat it like handing the file to a stranger who keeps it forever. Ensign checks the file for personal information first (see Triage). **A file that's personal by what it is gets no report,** whatever its contents show: a command history, a search index (KDE's Baloo, `locate`'s database), a clipboard store, the thumbnail cache, a browser profile, mail and chat, a credential store (`~/.ssh`, keyrings, `pass`, `.git-credentials`, `~/.aws`...), a core dump, a swap file, a system log, a virtual machine's disk. A content check finds only what it recognises; these hold your life by what they are. The infected and allowed lists show the red PERSONAL INFORMATION block under such a file, and `triage` says what it is. Documents, Downloads and Pictures aren't on the list (a downloaded installer is the usual false positive): they get a warning instead. **A file that isn't yours to send gets no report:** one another user owns (a service's data included), or anything in another user's home folder or root's; with sudo, Ensign can read them, but that isn't the right to hand them over. A file root owns outside anyone's home, what a package installed, is fine. The infected list says "Not yours" under such a file. **A file that holds a credential or your own details gets no report at all:** a file can't be sent with parts taken out, so Ensign says what it found and suggests looking the hash up instead. Email addresses alone are warned about, and the report goes ahead. It also warns you if the file is in a personal folder like Documents or Downloads. ClamAV's form asks for your name and an email address: tick its "Do not publish my name" box, and use an address that isn't tied to your Steam account or anything else of yours (never someone else's real one).

  Ensign never submits anything itself. A report is still allowed when triage says to treat the detection as real: the warning says the checks point the other way, and the choice is yours.

**Files too large for ClamAV.** ClamAV can't scan a file over 2 GiB, so it couldn't reproduce a detection from the whole file. When the sweep flagged one of its slices, though, `clamscan` flagged that slice as a file of its own, so the slice reproduces the detection: it's what the report sends. `ensign-scan report PATH` hashes the whole file to make sure it's unchanged, checks the slice with `clamscan` again (through memory, as the sweep does), and runs the personal-information check on the slice (only what's sent counts: a slice holding a credential or your details gets no report). The report has the slice's hashes and type, which bytes of the file it is, and the whole file's size and hashes. Ensign writes no copy of the slice: the submit steps stream it from the file, `tail -c +START FILE | head -c LENGTH | clamsubmit -p - ...`. ClamAV's web form needs a file, so the steps also show the command to write one yourself; delete it once it's sent, because until then Ensign's scans flag it too. A hit from the sweep's YARA pass, or from a whole-file hash signature, can't be cut this way (those signatures need the whole file), so it isn't reported, and Ensign says why.

**Report malware ClamAV misses** with `ensign-scan report malware PATH` (`--clamav-report PATH --malware`). ClamAV's malware form at <https://www.clamav.net/reports/malware> is for files it doesn't detect, so this is only for a file ClamAV calls clean: a file it already flags is refused, with a pointer to the false-positive report if that's what you meant. The file is scanned again first, and if newer signatures catch it now, there's nothing to report. The report (`malware-*.txt` in the same folder) holds the hashes, size, file type, ClamAV version, what the check just now found, the package or Steam game it came from, and a section for you to say why you believe it's malware; no file name, path, username or hostname. The same warning comes first, plus a reminder not to open or run the file, and that the form has a box for sharing it with other antivirus vendors. With ClamAV's own tool: `clamsubmit -n FILE -N NAME -e EMAIL`.
- **Allow it in Ensign** with `--allow PATH`. Ensign first hashes the file again, so you can only allow the exact content that was flagged, then asks you to confirm. An allowance is deliberately narrow:
  - it covers that exact content (its SHA-256), flagged by that exact signature, found by that exact engine. Identical copies elsewhere are covered too, since they're the same false positive. If the file changes, a different signature flags it, or another engine finds it, it's flagged again;
  - an allowance covers what ClamAV found, not what it didn't check: a file ClamAV didn't scan all of (it stopped at a limit, say) stays **not fully scanned** when every match in it is allowed, and is listed under NOT FULLY SCANNED with the reason;
  - a file flagged by more than one signature counts as allowed only when every one of them is. `--allow PATH` lists them all and allows them together; `--allow-folder` allows the one you name, and a file that another signature also flags stays infected, named by that one;
  - the sweep's YARA pass (see Large files) counts as its own engine, `clamav-yara`, and `--allow` says which engine found the file. Allowances made before 0.10.0 are ClamAV's, so a large file the YARA pass flagged, and that you allowed then, is flagged once more after the upgrade: check it, then allow it again;
  - allowed files don't count as infected for alerts or the exit code, but they're never hidden: every run ends with the folders and files you allowed within what it scanned (the `--list-allowed` layout, up to 10 files), and `--list-allowed` shows them all;
  - they're still rescanned when the signatures update, so once ClamAV fixes the false positive the file simply turns clean;
  - `--unallow PATH` undoes it.
- **Allow a whole folder's worth** with `--allow-folder FOLDER --signature NAME`, when one signature flags many files in one place (a large text dataset, say, where the pieces of a signature turn up by chance across gigabytes of text). It allows every file under the folder, subfolders included, that this signature flags right now, with one confirmation. Leave out `--signature` to see which signatures are flagged there.
  - **It's a snapshot.** Each file gets the same allowance `--allow` gives, tied to its own content. Nothing is allowed for being in the folder, so a file that appears there later, or an allowed file that changes, is flagged as infected again;
  - **Ensign tells you what to do next.** When that happens, the run lists those files under "NEW IN FOLDERS YOU ALLOWED" with the two commands for allowing them: the folder command again, or `--allow` for one file. Ensign runs neither. Check the files first;
  - **Files that can run code are left out.** A file in a format that can run code the moment a program loads it (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.bin`, `.joblib`) is never part of a folder allow, and neither is a file with the very same content as one. Each needs its own `--allow PATH`;
  - **A file that changed since its last scan is left out** until it has been scanned again;
  - `--unallow-folder FOLDER --signature NAME` undoes it for everything allowed under that folder, or allowed from it, for that signature.

**Every signature, not only the first.** ClamAV stops at the first signature that matches a file. So a false positive you allowed could hide a second, different detection in the same file. Ensign asks for every one:

- **Every file:** `clamscan` is always run with `--allmatch`, which names every signature that matches.
- **Files too large for ClamAV:** the sweep goes through every slice, and runs the YARA pass after a hit too.
- **Where you see them:** the infected list shows "Also flagged by" under each file, `triage` lists them (and treats a known malware family in any of them as real), and `report` says when a file has more than one, since ClamAV's form takes one signature name at a time.

**A second opinion from your package manager.** At the end of each scan, Ensign asks the package manager (pacman, dpkg or rpm; see `package_verification`) about every flagged file. Under the file, the report then says:

- **Likely false positive** when a package installed the file and it's still exactly what the package put there. A package is not a guarantee: an AUR package is a script anyone can publish. So the file stays flagged until you decide;
- **Package** when a package owns it but the file differs from what it installed (worth a closer look), or couldn't be compared.

The package manager checks the file on disk, a moment after Ensign hashed it. So Ensign hashes it again after the answer and drops the answer if the content changed. And "unchanged" counts only when the file and every folder above it belong to root and no one else can write to them. Otherwise whoever can write there could put the package's file back for the check and the flagged one after it, so a package file kept somewhere others can write (a service's own folder, say) gets "couldn't be compared" instead.

"Unchanged" also needs the package manager to show it checked, not just to stay quiet. pacman prints a summary line for each package it checks ("examplepkg: 3 total files, 0 altered files"): a package without one (pacman says "no mtree file" for a package it has no record to check against) gets "couldn't be compared". dpkg and rpm print only differences, so for them silence is all there is to go on, and it's trusted only when every line they printed was read and they exited as their manuals say a finished check does (dpkg 0 or 1; rpm 0, or non-zero with differences printed). Any line Ensign can't place, a warning or an error say, makes every file in that check "couldn't be compared", with the line as the reason; a file the package manager did say differs is still shown as differing. `--verify-packages` says "all installed files match" only under the same conditions.

**A second opinion from Steam.** For a flagged file in a Steam game folder (`steamapps/common/<game>/...`) of a library Steam lists for the file's owner, Ensign also looks it up in Steam's own record of that game: the depot manifests in Steam's `depotcache` folder, which list every file of the build you have installed with its SHA-1 (what "Verify integrity of game files" checks against). Nothing is downloaded and nothing is sent; Ensign reads those files and hashes only the flagged file. Under the file, the report then says:

- **Matches Steam's build** when Steam's record has the file with exactly these bytes. That shows where the file came from, not that it's safe: games have shipped malware inside their official Steam builds (PirateFi, Chemia, BlockBlasters, Beyond The Dark), and those files matched Steam's record. The record is also in your home folder, where anything running as you could change it along with the file. So it's never called a likely false positive, and the file stays flagged until you decide;
- **Warning** instead, when the file matches Steam's build but ClamAV names a known malware family (Vidar, Lumma, StealC, DarkKomet and others): real malware has shipped exactly this way. Investigation required;
- **Steam** when Steam's record lists the file with other contents. Some games rewrite their own files, so on its own this isn't a warning: the game may have changed it, or something else did;
- **Workshop** for Steam Workshop content (`steamapps/workshop/content/...`): uploaded by community members and not reviewed like a game's own build, and malicious items have been found before (Wallpaper Engine, Project Zomboid, People Playground). Items carrying programs, scripts or password-protected archives deserve the most suspicion.

A folder that only looks like a Steam library gets no line either: an unpacked download can carry its own `steamapps` folder, with a "record" that vouches for the malware next to it. Only the Steam folders in the owner's home, and the libraries their `libraryfolders.vdf` lists, count. A file the record doesn't list gets no line, and neither does anything in a Proton prefix (`compatdata`), the shader cache, or files a game's own launcher downloaded: those are where a malicious game's later stages land, and no record of Steam's covers them. Files outside Steam (a Wine prefix of your own, say) aren't covered either.

The answer is kept with the content it was checked against, so once the file changes it's no longer shown. It never changes a verdict, and it's left out of the report sent to ClamAV except for one line each: when a package owns the file, `--clamav-report` names the package (and whether the file still matches it), and for a file in a Steam game folder, it names the game and what Steam's record says (or that it's a Workshop item). Both help ClamAV's analysts find the file: a file in a game folder is usually unique to that game.

Allowances live in Ensign's own database. Ensign doesn't touch ClamAV or its signatures, so nothing else that uses clamd is affected. (ClamAV's own allow lists, `.sfp` and `.ign2` files in its database folder, work for every program using clamd. See ClamAV's documentation if that's what you want.)

### Shell history

A command history file (`.bash_history`, `.zsh_history`, fish's `fish_history`, `.python_history` and the like) records commands, it doesn't run them. So a hit in one is usually something you typed or pasted: a `curl ... | sh` install line, or a search for a signature's own text. The infected list says so under such a file. It can't be allowed the usual way either: an allowance is for exact content, and history changes with every command.

`ensign-scan triage` on a history file (bash, zsh, fish) adds a **History** section: the commands the signature matched in, shown whole with the signature's own text broken (`·`) and credentials masked, and when the file says each one ran. That time is the shell's own record, which anything running as you can edit: a hint, not proof. Where the file doesn't mark where commands start (plain history, without timestamps), it says the edges are a guess. A command longer than 64 KiB or 200 lines isn't printed: it's given by its place in the file (bytes from–to, and its size), with a command that shows it with control characters written out (`tail -c … | head -c … | cat -v | less`), unmasked and as the file is when you run it. The file is read in pieces, so a large one doesn't fill memory.

Then one question decides what to do. **Did you run it knowingly** (a search, a test, something pasted to study)? Then nothing harmful ran, and the commands can go. **If you don't recognise it,** treat it as something that ran as you, and keep the history as it is for now: it's the evidence. Copy it somewhere only you can read, run `ensign-scan persistence` for anything it set up to start by itself, scan wherever it downloaded to, and change any password or token typed around then. Clean the history afterwards.

Ensign doesn't change it, but `tools/scrub-history` in the repository removes whole commands from a history file: those holding a credential (what Ensign's personal-information check counts, run with Ensign's Python) and those holding text you name. It lists what would go first, credentials masked, and only changes the file with `--apply`:

```
PYTHONPATH=. python3 tools/scrub-history 'text from the flagged command'
PYTHONPATH=. python3 tools/scrub-history 'text from the flagged command' --apply
```

`--file` names another history file. Close other terminals first: shells write their history back when they exit. Then reload it in this one (bash: `history -c; history -r`). A credential it removes was still exposed: revoke or change it anyway.

## Customizing

Three optional sections in your `config.toml` extend Ensign's built-in lists. They are **additive only**: your entries are added, never replace a built-in one, and an entry that collides with a built-in is ignored with a warning.

```
[custom_threats."Win.Malware.Example-1234567-0"]
description = "What this signature generally means."
false_positive_note = "Optional: when it's commonly a false positive."

[custom_pacman_reasons]
"Some new mismatch type" = "What this pacman -Qkk reason means."

[custom_secrets]
high_dirs = ["myvault"]
high_prefixes = [["mywallet_", "wallets"]]
```

- **`[custom_threats]`** adds a note for a threat name. The name must match exactly, including the numbers.
- **`[custom_pacman_reasons]`** adds a note for a `pacman -Qkk` mismatch reason.
- **`[custom_secrets]`** adds paths that look like secrets stores. The keys are `high_dirs`, `high_dir_paths`, `high_filenames`, `high_extensions`, `high_scoped_filenames`, `high_prefixes`, `medium_prefixes` and `medium_extensions`. Folder entries match whole folder names, in order (`myapp/keys` matches `~/myapp/keys/`, not `~/myapp-old/keys/`). A HIGH match means the file is scanned but no hash of it is stored (see How Your Files Are Scanned); a MEDIUM match changes nothing yet. See `ensign_scan/secrets.py` for what the tiers mean.

The first time you run Ensign it writes a starter `config.toml` with all of these documented as comments. `config.example.toml` in the repo has the same content.

## Querying the Database Directly

Most day-to-day questions are covered by the commands above. But the database is just SQLite, kept locally at the path printed in the `Database:` line when Ensign starts (`~/.local/share/ensign-scan/system.db` unless you've set a custom `data_dir`) — for anything the built-in reports don't cover, `sqlite3` gets you there directly.

The `files` table's `scan_status` column is one of: `clean`, `infected`, `allowed` (flagged, and you allowed it), `incomplete` (not fully scanned, see Large files), `error`, `pending`, `classified` (from earlier versions, until that file is scanned).

See the details behind current errors:
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT filepath, scan_result FROM files WHERE scan_status='error';"
```

See which clean files Ensign treats as credential files (scanned, no hash kept):
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT filepath FROM files WHERE scan_status='clean' AND file_hash='';"
```

The list of paths/filenames/extensions used to make that call isn't arbitrary — see `docs/Classified_Paths_Research.md` for the sourcing behind each entry, and `ensign_scan/secrets.py` for the confidence tiers and how `hash_not_stored()` uses them.

See infected files and what triggered them:
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT filepath, threat_name FROM files WHERE scan_status='infected';"
```

Each hit is also kept as a finding (which engine, which signature, which content, and whether it's open, allowed, or gone because a later scan found nothing or the file changed), and second opinions are in `evidence`:
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT f.filepath, x.engine, x.signature, x.state FROM findings x JOIN files f ON f.id = x.file_id;"
```

Each file that was ever flagged also has a history (`history`): when it was flagged or allowed, when it changed, where flagged content moved or was copied to, and when its record was purged. Only those events are kept; files that were never flagged have none. `ensign-scan history` reads it for you (see History); to query it yourself:
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT at, event, status_before, status_after, signature, path FROM history ORDER BY at;"
```

Look up everything Ensign knows about one specific file:
```
sqlite3 ~/.local/share/ensign-scan/system.db "SELECT * FROM files WHERE filepath='/full/path/to/file';"
```

## Reporting Bugs and Security Issues

**Security vulnerabilities:** please don't open a public issue. Report them privately through the repository's **Security** tab (Advisories → Report a vulnerability). `SECURITY.md` explains what counts as a security bug for Ensign and what to expect after you report one.

**Bugs, false positives and feature ideas:** open an issue and pick the matching form. The bug and detection forms ask for the output of:
```
ensign-scan --diagnostics
```
It reports versions, settings and counts only: no paths, usernames, hostnames or file names. Anything else you paste (output, tracebacks) can contain those, so please redact them first, and never attach a scanned file or your Ensign database.

If a flagged file's threat name doesn't end in `.UNOFFICIAL`, the signature is ClamAV's own, and only ClamAV can fix it. The issue page links to their report forms.

## For Steam users: a note on Proton's 'Z:' drive

When developing Ensign, there wasn't anything to stop the walk from wandering and rescanning symlinks since I didn't understand them. You can imagine my surprise when the db was gradually growing in size despite not installing any updates or playing any new games. After some digging I found the culprit. Steam's Z: drive in Proton. The Z: drive allows steam to see and interact with your file system on linux. Nothing wrong with that. 

What I had failed to understand was that it included the ENTIRE system. INCLUDING ALL THE SNAPSHOTS (system backups)! So as a result, the db was seemingly growing by hundreds of thousands of files as it identifies files by the file paths. Example: ~/Pictures/IMG001.jpg would also show up as ~/.steam/path/to/z:/home/user/Pictures/IMG0001.jpg. A duplicate entry despite being the same file. Now take into account all the usual games that are in a user's steam library and all of those individual files, the walk would take literally days, going onto weeks, just to finish one sweep of the system.

The reason it kept compounding wasn't just that Z: mirrored the whole filesystem — it's that Z: pointing back at `/` (The root directory, where everything exists beneath it) also mirrored itself. A snapshot taken of the system would include a copy of the Z: drive, which pointed back at `/`, which contained the Steam compatdata folder, which contained more snapshots, each with their own Z: drive pointing back at `/` again. So the walk wasn't just duplicating files — it was recursively duplicating its own duplicates, with the depth compounding on every snapshot layer. For a time it was quite literally logging backups of the backups of the backups, REGARDLESS OF HOW MANY LAYERS DEEP IT WENT.

Hence why for this build, I've opted to set followlinks to False in the walk function itself:

`for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):`

That way there's no endless cascade of walking a single directory. Symlinked directories are skipped entirely now — the walk sees them but never descends in. Individual files that happen to be symlinks (like a shortcut to a document) are still followed and scanned through to their real target, same as before — it's only symlinked directories that stopped getting wandered into.

## Transparency
Ensign tries to be upfront about what it can and can't do. Files it couldn't fully scan are reported as such and are never called clean, and its known limits, such as malware running as your own user, are written down in [What Ensign Touches, and What It Can't See](#what-ensign-touches-and-what-it-cant-see). If you find a gap that isn't documented, please open an issue, or report it privately if it's a security problem.

## Last Note
This readme will be updated when needed. IE. FAQ questions that keep getting asked, or something needs further explanation. 

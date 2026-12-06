# A sandbox for the YARA pass: design

Status: **approved 2026-12-05.** Decided the same day: under `sudo` the child runs as the file's owner, and there's no YARA pass without Landlock. **Amended 2026-12-06** (the pre-release audit): the owner's processes could signal a child running as the owner, pausing the sweep forever (SIGSTOP) or faking the sandbox stopping it (SIGSYS). Now only the child's filesystem identity is the owner's, which every file access is checked against; its real and saved user stay root, with no capabilities, and Linux checks a signal against those. The research and its test conditions are in [`YARA_Sandbox_Research.md`](YARA_Sandbox_Research.md).

## Intent

The sweep's YARA pass parses hostile files (over 2 GiB) with yara-x, in a child process that has no sandbox. Give it the same kind of sandbox `clamscan` has, so a bug yara-x is made to hit can't read your other files, write anything, start programs, use the network, or touch other processes.

**Goals**
- The child can read only the one file it's scanning, writes nothing, starts nothing, opens no connections.
- Under `sudo`, it runs as the file's owner, with no capabilities.
- If the sandbox can't be applied, the YARA pass doesn't run, and the file says so. It never runs without the sandbox.

**Non-goals**
- Changing what the YARA pass finds, or how fast it scans.
- The personal-information worker (`personal.py`). It has the same problem and gets its own design afterwards.

## What the prototype showed

On Linux 6.18, x86_64, Python 3.13, yara-x 1.25.0, with 30,000 synthetic rules (see the research doc):

- yara-x loads its rules and then scans a file inside a sandbox that allows reading that one file and nothing else, with `clamscan`'s list of system calls. It found a planted string in a 300 MiB and a 3 GiB file, at the same speed as without the sandbox.
- The sandbox was in force: another file was refused, and opening a socket ended the process.
- The reads yara-x makes outside its own folders happen while it starts, not while it scans.

## How it works

**One child per file.** Landlock's rules can't be added to once applied, so a child that may read only "this file" can only scan this file. Each swept file gets its own child, which:

1. starts, imports yara-x, and loads the rules from its stdin (sent by Ensign, as today);
2. builds the Landlock rules: read the one file it was given (by its descriptor, so it's that very file, not whatever its path holds later); write nothing; run nothing;
3. switches user (see Under `sudo`), leaves the terminal's session, turns off core dumps and new privileges;
4. applies Landlock, then the system-call filter;
5. only then scans `/proc/self/fd/N`, writes its answer on stdout, and exits.

Everything before step 4 handles only Ensign's own rules, never the file's bytes. Steps 2 to 4 reuse the `clamscan` launcher's code (`sandbox.py`), split so it can lock down the process it runs in instead of starting another program.

Today's child lives for a whole sweep and gets each file over a socket. That ends: no socket, no reuse. A crash (`SIGBUS` when the file shrinks mid-scan) still ends only that child, and the file is recorded as it is today.

**The system calls.** The YARA child gets its own list, traced from the child itself after the lockdown point. It has no `execve` (it starts nothing). `prlimit64` and `sched_getaffinity` are allowed only for itself, as for `clamscan`. The weekly test that traces `clamscan` on the newest Arch packages traces the YARA child too, on x86_64 and ARM.

**Under `sudo`, the child's file access is the file's owner's, with no capabilities** (amended 2026-12-06; see Status). It has to open the file by path (`/proc/self/fd/N`), and that open is checked against the file's permissions as the child's filesystem identity (`setfsuid`), so that must be a user that can read it; the owner can. Its real and saved user stay root, so the owner's processes can't signal it. A file root owns (a virtual machine's disk in `/var/lib`, say) is scanned as root, but with every capability dropped and inside Landlock, which allows writing nothing. A file whose owner can't read it (its owner's read bit off) gets no YARA pass, and the file says so. Run as yourself (no `sudo`), the child runs as you, with no capabilities.

Considered and not chosen: the `clamav` user with one capability, read-any-file (`CAP_DAC_READ_SEARCH`), narrowed by Landlock to the one file. It works too (prototyped); the owner was chosen for having no capability at all.

**No YARA pass without Landlock.** Landlock is what limits which files the child can touch; seccomp limits only which system calls it makes, and opening, reading and writing files are calls it needs. Without Landlock, a hijacked child could read any file its user can, and write any file its user can: as you, a line in `~/.bashrc`; as root (a root-owned file under `sudo`), a system file. So without Landlock the YARA pass doesn't run, `--allow-no-landlock` doesn't change that (it's for `clamscan`, which under `sudo` runs as `clamav`), and each file it would have swept with YARA stays not fully scanned with a note saying the YARA pass needs Landlock. The slices still run through `clamscan`.

## How it fails

Every failure ends with the file **not fully scanned**, with the reason, never clean:

- The sandbox can't be applied (no Landlock, whatever the flag; no list for this CPU; a step refused, such as the switch to the file's owner): the YARA pass doesn't run for that file, said as such.
- The child is ended by the sandbox (`SIGSYS`): recorded as for `clamscan`, that the file may have been made to attack the engine, or an update needs a new system call. Two in a row before any answer: the rest of the sweep's YARA passes are recorded as not run, with the likely cause.
- The child crashes or the file shrinks mid-scan: as today.
- A slice hit, or a YARA hit found before, still stands, as today.

## Limits

- **Start-up for each file.** Each swept file now pays for starting Python, importing yara-x and loading the rules. With 30,000 synthetic rules that was 1.3 s; with ClamAV's real rules it isn't measured yet. Only files over 2 GiB are swept, and each takes seconds to minutes to scan, so this should be small next to the scan. Each run logs how long start-up took.
- **The rules aren't sandboxed input.** They come from ClamAV's databases, root's, and are compiled in Ensign's own process before the child starts, as today. The sandbox is about the scanned file.
- **yara-x's own code runs inside the child before the lockdown** (import, rule loading). That's Ensign's and yara-x's code on Ensign's data, not the file's.

## Still unverified

- Start-up time with real rules (it will be logged).
- 64-bit ARM (the weekly trace on ARM will cover it before the PR merges).
- A `SIGBUS` inside the sandbox (a test will cover it).

## How it will be tested

Test-first, each test seen to fail before the code that makes it pass:

1. **It finds what it found before:** a sweep with stand-in rules finds a planted string through the sandboxed child.
2. **It's locked down while it scans:** during a scan, the child's `/proc/PID/status` shows the seccomp filter, no-new-privileges and no capabilities; under `sudo`, its filesystem identity is the file's owner, for a file another user owns and for one root owns, its real user is root, and the owner can't signal it (the root part runs only as root, as other tests do).
3. **The lockdown holds** (the in-process lockdown itself, run in a test child): another file is refused, writing is refused, a socket and starting a program end it.
4. **It never runs unsandboxed:** with the sandbox made impossible (a stand-in that fails it), and with Landlock reported missing (with and without `--allow-no-landlock`), the file is not fully scanned, with the reason, and yara-x never scanned it.
5. **`SIGBUS`:** a file that shrinks during the scan is recorded as today.
6. **The system-call list:** the weekly trace test covers the YARA child.

## Order of PRs

1. `sandbox.py`: the lockdown split out so it can run in the current process; the YARA child's system-call list; tests 3 and 6.
2. `yarachild.py` and the sweep: one sandboxed child per file, the switch to the file's owner, no YARA pass without Landlock, the failure handling; tests 1, 2, 4 and 5; README (the sandbox section and the sweep's "Runs in its own process") and CHANGELOG.

## Decided

1. Under `sudo`: the file's owner, with no capabilities (2026-12-05).
2. Without Landlock: no YARA pass, stated on each file; `--allow-no-landlock` doesn't apply to it (2026-12-05).

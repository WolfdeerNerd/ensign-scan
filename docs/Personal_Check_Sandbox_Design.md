# Sandboxing the personal-information check: design

Research and the prototype's results: `Personal_Check_Sandbox_Research.md`.

## Intent

The personal-information check reads whole files ClamAV flagged, which may have been made to attack whatever reads them, and the result decides whether Ensign will prepare a report. Today it reads them with no sandbox: in Ensign's own process (one worker, `triage`, `report fp`), or in a child that runs as Ensign's user (root under `sudo`) and inherits the terminal. A bug in what parses the bytes (CPython's `re` or `hashlib`) would hand that process everything its user can reach.

## Goals

- Every check of a flagged file's content runs in a sandboxed child, one per file, which can touch nothing but that file's open descriptor and its own output.
- A child that fails, or that the sandbox stops, means "couldn't be checked", which every caller already handles (no report, and it says why). Never a quiet fallback.
- Same results as today.

## Non-goals

- Faster checks. Accuracy over speed: a child per file costs about 120 ms (measured, 2 cores), however many workers there are.
- The check's own logic: what counts as personal information doesn't change.
- `triagereport.py`'s check of the report Ensign wrote: that's Ensign's own text, not the flagged file, and stays in Ensign's process.

## What the prototype showed

On Python 3.13.18, Linux 6.18, x86_64: once its patterns are built, the check runs to the end with no system call that takes a path, only the open descriptor, and gives a byte-for-byte identical result (1.2 GB made-up file, 170 s against 165 s). As written, though, `_check()` rebuilds its patterns on every call, which stats the home folder and opens `/etc/passwd`: under the sandbox it was killed at once. Building the patterns before the lockdown fixed it.

## The design

**One child per file, locked down before it reads.** Each child:

1. reads from Ensign, on its stdin, what identifies you (username, real name, hostname, home path) and the sizes the check reads in, imports what the check needs, and builds its patterns. Ensign works out who you are itself: the child never looks anything up, and never reads `/etc/passwd`;
2. locks down (`sandbox.lock_down_here`, with a list of its own):
   - **no system call that takes a path**: no `openat`, no `stat` family, no `unlink`, nothing that names a file. It can use only descriptors it already holds: the file (read-only), its stdout and stderr (pipes to Ensign). With no way to name a file, it can't open, create or change one;
   - no `ioctl`, sockets, new processes, `kill` or `ptrace` (none are on the list; any of them ends it);
   - Landlock, with no paths at all, where the kernel has it: a second layer;
   - a session of its own, `/dev/null` for a terminal on stdin, stdout or stderr, not dumpable, no core dump;
   - every capability dropped (checked with `capget`);
3. reads the file through its descriptor, writes the result as JSON, and exits.

**Under `sudo`, it stays root, with no capabilities.** Unlike the YARA child, it never opens the file again, so whose permissions it has doesn't matter: it can't name a file, signal or trace a process, or use a terminal. Switching to the file's owner or to `nobody` would add a step that changes nothing it can do. The capabilities go, since they're what lets root past file permissions and into terminals.

**Without Landlock, it still runs.** The no-path list is what keeps it from files; Landlock is a second layer. (The YARA child needs Landlock because yara-x reopens the file by path, so `openat` has to be on its list.) This is stated in the README.

**Every caller:**

| Caller | Today | With this |
|---|---|---|
| Infected list (`Checks`), several workers | unsandboxed child | sandboxed child |
| Infected list, one worker | Ensign's own process | sandboxed child |
| `triage` (`check()`) | Ensign's own process | sandboxed child |
| `report fp` (`check()`) | Ensign's own process | sandboxed child |
| `report fp`, a sample of a large file (`check_bytes()`) | Ensign's own process | sandboxed child, the sample handed in memory (a `memfd`) |
| `triagereport.py`, Ensign's own report text | Ensign's own process | unchanged |

**The patterns** are built once in the child, before the lockdown, from what Ensign sent, and passed to `_check()` (instead of `_check()` building them itself), so nothing path-based runs after it.

**The answer is hostile too.** A child taken over writes it. Ensign checks it field by field (known kinds, whole numbers, a real hash, a size that matches what was read), and the labels it shows are its own, never the child's. What it can't check is a lie: a child taken over can answer "nothing found". The sandbox keeps that the only harm it can do. This is stated in the README.

**The sample `report fp` cuts** is written to a memory file (`memfd`) and handed over opened read-only. Landlock refuses rules for a memory file; the reader's Landlock layer names no path at all, which it doesn't need to, since Landlock doesn't stop reading a descriptor that's already open.

## How it fails

- **The sandbox can't be applied** (the kernel refuses seccomp, the capabilities can't be dropped, no list for this CPU): the child exits 125 with the reason. The file couldn't be checked, the reason is given, and no report is prepared.
- **The sandbox stops it** (a call not on the list): couldn't be checked, "the sandbox stopped the check: the file may have been made to attack it, or an update needs a new system call", with the `journalctl` command that names the call. If a Python update needs a new call, every file says so; nothing is ever reported as checked.
- **It ends any other way** (killed, out of memory, an answer that isn't valid JSON): couldn't be checked, with how it ended.
- **No fallback.** Today a failed child is followed by a check in Ensign's own process. That would read the same hostile file with no sandbox, so it goes. Every caller already handles "couldn't be checked" by refusing the report and saying why.

## Limits

- A CPU with no system-call list (anything but x86_64 and aarch64) gets no check: every file couldn't be checked, and reports are refused. That's stated.
- The child can still use the CPU and memory: an input built to make the regular expressions slow makes the check slow (they were checked against crafted inputs in #200's variant sweep: milliseconds for 200 KB). There's no time limit, by the project's rule.
- Under `sudo`, it holds root's user ID without capabilities. With no path, signal, trace or terminal calls, that ID gives it nothing more than another user's would.

## Unverified

- The aarch64 list: built from the same names; checked on ARM in CI by the strace test, as for the YARA list.
- A late import inside `_check()` on a path the prototype didn't take (`human_size`, when the file shrinks mid-read): the child will import it before the lockdown, and a test will shrink a file mid-check.

## Testing

1. **The list:** an strace test of the real check under the lockdown (as for `yara_syscall_list_test.py`), with a file that exercises every path: ASCII and UTF-16 text, credentials, a documentation example, a file that shrinks mid-read. Both architectures' names are checked.
2. **It's confined:** in the child, opening any file, creating one, a socket and an `ioctl` all end it or are refused; `/proc` shows seccomp on, no capabilities, not dumpable (its `/proc` files are root's).
3. **Same results:** every existing personal-check test passes through the child, for each caller.
4. **Failure:** the lockdown failing (exit 125), a SIGSYS kill, and a garbled answer each give "couldn't be checked" with the reason, and no report, for the infected list, `triage` and `report fp`. A test that fails if the check is ever done in Ensign's own process after a child failed.
5. **No terminal:** started from a pseudo-terminal, the child holds none.

## PR order

1. `sandbox.py`: the no-path list and a lockdown that doesn't need Landlock; tests 1 (the list, run on a stand-in reader) and 2.
2. `personal.py` and its callers: who you are sent from Ensign, patterns built before the lockdown, the sandboxed child for every caller, the `memfd` sample, no fallback; tests 3 to 5; README and CHANGELOG.
3. The 0.14.0 bump, with the YARA sandbox (#202, #203) and #204.

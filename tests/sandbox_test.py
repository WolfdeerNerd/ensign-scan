"""The sandbox clamscan runs in (ensign_scan/sandbox.py).

  * a program inside it can't read a file it wasn't given, write outside its
    temporary folder, open a network or Unix socket, run another program,
    start a process or trace one; it can still write its temporary folder;
  * it can change or read only its own process (prlimit64, sched_getaffinity),
    and it has no terminal: none on stdin, stdout or stderr, and it can't type
    into the one Ensign was started from (TIOCSTI), even through a terminal
    handed to it on another descriptor;
  * the rules are the ones Ensign itself builds (clamd._command), so this
    checks those, not a copy;
  * when the sandbox can't be applied, nothing runs (exit FAILED), and the
    files are errors, never "clean";
  * a clamscan the sandbox kills before it reports anything doesn't make
    Ensign rerun the batch once per file: after two such runs, every file
    left is an error;
  * the dynamic loader is found from the program itself;
  * lock_down_here(), the lockdown a process applies to itself (the YARA
    child's): afterwards it reads only the file it was given, writes
    nothing, opens no socket and runs nothing; it has no capabilities and
    no terminal; with a user, it runs as that user, and as root with no
    capabilities; without Landlock it refuses, flag or not.
  * lock_down_reader(), the personal-information check's: no call that names
    a file is on its list, so opening, creating, stat-ing a file, a socket,
    an ioctl or running a program all end it, with or without Landlock; it
    has no capabilities and isn't dumpable, and as root stays root;
  * as root, the launcher never runs a program as root without a user to
    switch to;

The stand-in is a small C program built here (needs a C compiler; skipped
with a note otherwise). It does one forbidden thing, named by
ENSIGN_HOSTILE, and says whether it worked.

    python3 tests/sandbox_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import ctypes  # noqa: E402
import os  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import clamd as clamd_mod, sandbox  # noqa: E402
from ensign_scan.clamd import DEFAULT_LIMITS, ScanStatus  # noqa: E402

# --- the loader is found from the program ------------------------------------------------------
loader = sandbox.interpreter(sys.executable)
assert loader is None or os.path.isfile(loader), loader
assert sandbox.interpreter(__file__) is None, "a script has no ELF loader"
print("loader test passed ✓")

# --- the ARM list has every x86_64 call, by name ----------------------------------------------
# ARM's kernel has only the newer form of some calls; arch_prctl is x86 only.
NEWER = {"access": "faccessat", "mkdir": "mkdirat", "rmdir": "unlinkat", "unlink": "unlinkat",
         "readlink": "readlinkat", "chmod": "fchmodat", "rename": "renameat", "getdents": "getdents64",
         "time": "clock_gettime", "dup2": "dup3"}
x86, arm = sandbox._X86_64, sandbox._AARCH64
for name in x86:
    if name != "arch_prctl":
        assert NEWER.get(name, name) in arm, f"{name} has no ARM form"
assert set(arm) - set(x86) <= {"renameat2"}, set(arm) - set(x86)
for table in (x86, arm):
    assert len(set(table.values())) == len(table), "a number given twice"
assert sandbox._ARCHES["aarch64"][0] == 0xC00000B7 and sandbox._ARCHES["x86_64"][0] == 0xC000003E
print("system-call list test passed ✓")

# --- a call that can act on another process is on a list only if it's limited to this one ------
# The filter checks a process ID only as the first argument, and only for 0,
# which means "this process" for these calls:
PID_FIRST = {"prlimit64", "sched_getaffinity", "sched_setaffinity", "sched_getparam",
             "sched_setparam", "sched_getscheduler", "sched_setscheduler", "sched_getattr",
             "sched_setattr", "sched_rr_get_interval", "getpgid", "getsid", "get_robust_list",
             "migrate_pages", "move_pages"}
# For these it can't: the process ID isn't first, sits in memory the filter
# can't read, or 0 means something wider (kill(0): the whole process group).
NEVER = {"kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "ptrace",
         "process_vm_readv", "process_vm_writev", "process_madvise", "process_mrelease",
         "pidfd_open", "pidfd_send_signal", "pidfd_getfd", "kcmp", "getpriority", "setpriority",
         "ioprio_get", "ioprio_set", "setpgid", "capget", "capset", "perf_event_open",
         "wait4", "waitid"}
assert set(sandbox._SELF_ONLY) <= PID_FIRST, set(sandbox._SELF_ONLY) - PID_FIRST
for label, names in (("x86_64", set(x86)), ("aarch64", set(arm)), ("YARA", set(sandbox._YARA_CALLS))):
    unguarded = names & PID_FIRST - set(sandbox._SELF_ONLY)
    assert not unguarded, f"{label}: {sorted(unguarded)} can act on another process (not in _SELF_ONLY)"
    assert not names & NEVER, f"{label}: {sorted(names & NEVER)} can act on another process, and can't be limited"
print("own-process-only list test passed ✓")

# --- a sandbox that can't be applied runs nothing ----------------------------------------------
with tempfile.TemporaryDirectory() as d:
    marker = Path(d, "ran")
    # A rule for a folder that can't be opened (command() leaves out missing
    # folders, so this calls the sandbox program itself).
    wrapped = [sys.executable, "-I", "-S", sandbox.__file__, "--read", str(Path(d, "does-not-exist")),
               "--exec", "/bin/sh", "--", "/bin/sh", "-c", f"touch {marker}"]
    done = subprocess.run(wrapped, capture_output=True, text=True)
    assert done.returncode == sandbox.FAILED, (done.returncode, done.stderr)
    assert "clamscan was not run" in done.stderr, done.stderr
    assert not marker.exists(), "nothing runs when the sandbox can't be applied"
print("not-applied test passed ✓")

# --- an unexpected error in the launcher is a sandbox failure, never clamscan's own exit code ------
# Python's own exit for an uncaught error is 1, which is clamscan's "found" code: every file in the
# batch would be recorded as an error with a traceback's last line as its reason.
with tempfile.TemporaryDirectory() as d:
    marker = Path(d, "ran")
    wrapped = [sys.executable, "-I", "-S", sandbox.__file__, "--read-fd", "not-a-number",
               "--exec", "/bin/sh", "--", "/bin/sh", "-c", f"touch {marker}"]
    done = subprocess.run(wrapped, capture_output=True, text=True)
    assert done.returncode == sandbox.FAILED, \
        f"an unexpected error in the launcher exited {done.returncode}, not FAILED: {done.stderr[-300:]}"
    last = done.stderr.strip().splitlines()[-1]
    assert last == "ensign sandbox: an unexpected error in the sandbox launcher (ValueError); clamscan was not run", last
    assert "Traceback" not in done.stderr, "only the error's name is said"
    assert not marker.exists(), "nothing runs"
print("unexpected launcher error test passed ✓")

def landlock_here() -> bool:
    return ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1) >= 1


# --- lock_down_here(): a process locking itself down (the YARA child) ---------------------------
# Each attempt runs in a child of its own, which locks itself down with only
# GIVEN readable, then does one thing and says what happened. "killed" is the
# system-call filter ending it (SIGSYS).
HERE = r"""
import os, socket, sys, time
sys.path.insert(0, sys.argv[1])
from ensign_scan import sandbox
given, other, action = os.open(sys.argv[2], os.O_RDONLY), sys.argv[3], sys.argv[4]
user = tuple(int(x) for x in sys.argv[5].split(":")) if len(sys.argv) > 5 else None
if action == "no-landlock":
    sandbox.landlock_abi = lambda: 0
sandbox.lock_down_here([given], user)
def say(what):
    os.write(1, what.encode() + b"\n")
try:
    # os.open, as yara-x opens it: Python's open() also asks ioctl whether
    # it's a terminal, and the YARA child's list has no ioctl.
    if action == "read-given":
        fd = os.open(f"/proc/self/fd/{given}", os.O_RDONLY)
        say("WORKED" if os.read(fd, 5) == b"given" else "wrong bytes")
    elif action == "read-other":
        os.read(os.open(other, os.O_RDONLY), 1); say("WORKED")
    elif action == "write":
        os.open(other + ".new", os.O_WRONLY | os.O_CREAT, 0o600); say("WORKED")
    elif action == "socket":
        socket.socket(socket.AF_UNIX); say("WORKED")
    elif action == "exec":
        os.execv("/bin/true", ["/bin/true"]); say("WORKED")
    elif action in ("hold", "no-landlock"):
        say("ready")
        time.sleep(30)
except OSError:
    say("refused")
"""


def here(action: str, given: Path, other: Path, user=None, wait=False):
    argv = [sys.executable, "-I", "-c", HERE, str(ROOT), str(given), str(other), action]
    if user is not None:
        argv.append(f"{user[0]}:{user[1]}")
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if wait:   # the caller reads the child's /proc status while it holds
        return proc
    out, err = proc.communicate(timeout=60)
    if proc.returncode == -31:
        return "killed"
    return out.strip() or f"exit {proc.returncode}: {err.strip()[-300:]}"


def signal_as(uid: int, pid: int, sig: int) -> bool:
    """Whether a process running as `uid` may send `sig` to `pid`."""
    child = os.fork()
    if child == 0:
        try:
            os.setgroups([])
            os.setresgid(uid, uid, uid)
            os.setresuid(uid, uid, uid)
            os.kill(pid, sig)
            os._exit(0)
        except PermissionError:
            os._exit(1)
        except BaseException:
            os._exit(2)
    _, code = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(code) in (0, 1), "the signal test itself failed"
    return os.waitstatus_to_exitcode(code) == 0


def status_of(proc, keep: bool = False) -> dict:
    """The held process's /proc status; then it's ended, unless `keep`."""
    line = proc.stdout.readline().strip()
    assert line == "ready", f"the child didn't lock down: {line!r} {proc.stderr.read()[-300:]}"
    fields = dict(row.split(":", 1) for row in Path(f"/proc/{proc.pid}/status").read_text().splitlines())
    # The kernel shows a process that isn't dumpable as root's in /proc, so
    # its own user can't attach to it (ptrace) or write its memory.
    fields["mem owner"] = str(Path(f"/proc/{proc.pid}/mem").stat().st_uid)
    if not keep:
        proc.kill()
        proc.communicate()
    return {k: v.strip() for k, v in fields.items()}


with tempfile.TemporaryDirectory() as d:
    os.chmod(d, 0o755)
    given, other = Path(d, "given.bin"), Path(d, "other.bin")
    given.write_bytes(b"given bytes")
    other.write_bytes(b"other bytes")
    for f in (given, other):
        os.chmod(f, 0o644)
    # Without Landlock it refuses (exit FAILED), whatever --allow-no-landlock says
    # for clamscan: without it, the process could read and write any file its user can.
    proc = here("no-landlock", given, other, wait=True)
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == sandbox.FAILED and "ready" not in out, \
        f"lock_down_here() went ahead without Landlock: exit {proc.returncode}, {out!r} {err[-300:]!r}"
    assert "the YARA pass was not run" in err, err
    if not landlock_here():
        print("in-process lockdown test skipped, past the no-Landlock refusal: no Landlock here")
    elif sandbox.machine() is None:
        print(f"in-process lockdown test skipped: no system-call list for {platform.machine()}")
    else:
        assert here("read-given", given, other) == "WORKED", "can't read the file it was given"
        for action, want in (("read-other", "refused"), ("write", "refused"),
                             ("socket", "killed"), ("exec", "killed")):
            got = here(action, given, other)
            assert got == want, f"{action}: {got!r}, not {want!r}, after lock_down_here()"
        assert not Path(str(other) + ".new").exists(), "a file was created"
        st = status_of(here("hold", given, other, wait=True))
        assert st["Seccomp"] == "2" and st["NoNewPrivs"] == "1", st
        assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, \
            f"capabilities left: CapEff {st['CapEff']} CapPrm {st['CapPrm']}"
        # Its user (under sudo, the owner of the file it scans) could
        # otherwise rewrite its answer from outside.
        assert st["mem owner"] == "0", \
            f"still dumpable after lock_down_here(): its /proc files are user {st['mem owner']}'s"
        if os.geteuid() == 0:
            # Another user's file: file access as its owner (the filesystem
            # identity), while the process itself stays root's, with no
            # capabilities: the owner can't signal it (stop it, or fake the
            # sandbox stopping it).
            os.chown(given, 65534, 65534)
            os.chmod(given, 0o600)
            os.chmod(other, 0o600)
            held = here("hold", given, other, user=(65534, 65534), wait=True)
            st = status_of(held, keep=True)
            sent = {sig.name: signal_as(65534, held.pid, sig) for sig in (signal.SIGSTOP, signal.SIGSYS)}
            held.kill()
            held.communicate()
            assert not any(sent.values()), f"the file's owner could signal the locked-down process: {sent}"
            assert st["Uid"].split() == ["0", "0", "0", "65534"], f"not the owner's file access only: {st['Uid']}"
            assert st["Gid"].split()[3] == "65534" and int(st["CapEff"], 16) == 0, st
            assert here("read-given", given, other, user=(65534, 65534)) == "WORKED"
            # What the owner can't read, neither can it: no root powers.
            os.chmod(given, 0o000)
            assert here("read-given", given, other, user=(65534, 65534)) == "refused", \
                "read a file its owner can't"
            os.chmod(given, 0o600)
            # A user id past 2**31 - 1 (container and user-namespace ranges):
            # still that owner's file access, not a lockdown that fails.
            big = 3_000_000_000
            os.chown(given, big, big)
            got = here("read-given", given, other, user=(big, big))
            assert got == "WORKED", f"an owner with user id {big} got no lockdown: {got}"
            st = status_of(here("hold", given, other, user=(big, big), wait=True))
            assert st["Uid"].split() == ["0", "0", "0", str(big)], f"not user {big}'s file access: {st['Uid']}"
            os.chown(given, 65534, 65534)
            # As root (a root-owned file under sudo): still root, but with no capabilities.
            os.chown(given, 0, 0)
            st = status_of(here("hold", given, other, user=(0, 0), wait=True))
            assert st["Uid"].split()[0] == "0", st
            assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, \
                f"root kept capabilities: CapEff {st['CapEff']} CapPrm {st['CapPrm']}"
            assert here("read-given", given, other, user=(0, 0)) == "WORKED"
            assert here("write", given, other, user=(0, 0)) == "refused", "root without capabilities wrote"
        else:
            print("in-process lockdown test: the user-switch part needs root, skipped")
        print("in-process lockdown test passed ✓")

# --- lock_down_reader(): the personal-information check's lockdown ------------------------------
# Like lock_down_here(), but with no system call that takes a path: the
# process can use only the descriptors it holds, so it can't open, create,
# change or even look up a file, with or without Landlock.
READER = r"""
import fcntl, os, socket, sys, termios, time
sys.path.insert(0, sys.argv[1])
from ensign_scan import sandbox
given, other, action = os.open(sys.argv[2], os.O_RDONLY), sys.argv[3], sys.argv[4]
user = tuple(int(x) for x in sys.argv[5].split(":")) if len(sys.argv) > 5 else None
if action.startswith("no-landlock"):
    sandbox.landlock_abi = lambda: 0
if action == "read-memfd":   # a sample held in memory (report fp), read-only
    m = os.memfd_create("sample")
    os.write(m, b"given bytes")
    given = os.open(f"/proc/self/fd/{m}", os.O_RDONLY)
    os.close(m)
sandbox.lock_down_reader(user)
def say(what):
    os.write(1, what.encode() + b"\n")
try:
    if action in ("read-given", "read-memfd"):
        say("WORKED" if os.read(given, 5) == b"given" else "wrong bytes")
    elif action in ("read-other", "no-landlock-read-other"):
        os.read(os.open(other, os.O_RDONLY), 1); say("WORKED")
    elif action == "write":
        os.open(other + ".new", os.O_WRONLY | os.O_CREAT, 0o600); say("WORKED")
    elif action == "stat":
        os.stat(other); say("WORKED")
    elif action == "socket":
        socket.socket(socket.AF_UNIX); say("WORKED")
    elif action == "ioctl":
        fcntl.ioctl(1, termios.TIOCGWINSZ, b"\0" * 8); say("WORKED")
    elif action == "exec":
        os.execv("/bin/true", ["/bin/true"]); say("WORKED")
    elif action in ("hold", "no-landlock-hold"):
        say("ready")
        time.sleep(30)
except OSError:
    say("refused")
"""


def reader(action: str, given: Path, other: Path, user=None, wait=False):
    argv = [sys.executable, "-I", "-c", READER, str(ROOT), str(given), str(other), action]
    if user is not None:
        argv.append(f"{user[0]}:{user[1]}")
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if wait:
        return proc
    out, err = proc.communicate(timeout=60)
    if proc.returncode == -31:
        return "killed"
    return out.strip() or f"exit {proc.returncode}: {err.strip()[-300:]}"


with tempfile.TemporaryDirectory() as d:
    os.chmod(d, 0o755)
    given, other = Path(d, "given.bin"), Path(d, "other.bin")
    given.write_bytes(b"given bytes")
    other.write_bytes(b"other bytes")
    for f in (given, other):
        os.chmod(f, 0o644)
    if sandbox.machine() is None:
        print(f"reader lockdown test skipped: no system-call list for {platform.machine()}")
    else:
        assert not hasattr(sandbox, "_READER_CALLS") or not set(sandbox._READER_CALLS) & {
            "openat", "open", "creat", "stat", "lstat", "newfstatat", "statx", "fstat", "access",
            "faccessat", "faccessat2", "readlink", "readlinkat", "unlink", "unlinkat", "rename",
            "renameat", "renameat2", "mkdir", "mkdirat", "chdir", "chmod", "fchmodat", "chown",
            "fchownat", "truncate", "link", "linkat", "symlink", "symlinkat", "execve", "execveat",
            "open_tree", "name_to_handle_at", "open_by_handle_at", "ioctl"}, \
            "a call that names a file, or ioctl, is on the reader's list"
        got = reader("read-given", given, other)
        assert got == "WORKED", f"lock_down_reader() can't read the file it was given: {got}"
        got = reader("read-memfd", given, other)
        assert got == "WORKED", f"lock_down_reader() can't read a memory file it was given: {got}"
        for action in ("read-other", "write", "stat", "socket", "ioctl", "exec"):
            got = reader(action, given, other)
            assert got == "killed", f"{action}: {got!r} after lock_down_reader(), not ended by the filter"
        assert not Path(str(other) + ".new").exists(), "a file was created"
        # Without Landlock it still locks down, and still can't open anything:
        # the list, not Landlock, is what keeps it from files.
        got = reader("no-landlock-read-other", given, other)
        assert got == "killed", f"without Landlock, lock_down_reader() didn't lock down and end the open: {got!r}"
        for action in ("hold", "no-landlock-hold"):
            st = status_of(reader(action, given, other, wait=True))
            assert st["Seccomp"] == "2" and st["NoNewPrivs"] == "1", (action, st)
            assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, (action, st)
            assert st["mem owner"] == "0", f"{action}: still dumpable after lock_down_reader()"
        if os.geteuid() == 0:
            # Under sudo it stays root, with no capabilities: it never opens
            # anything again, so whose permissions it has changes nothing.
            st = status_of(reader("hold", given, other, wait=True))
            assert st["Uid"].split()[0] == "0", st
            assert int(st["CapEff"], 16) == 0 and int(st["CapPrm"], 16) == 0, \
                f"root kept capabilities: CapEff {st['CapEff']} CapPrm {st['CapPrm']}"
            assert reader("read-given", given, other) == "WORKED"
        print("reader lockdown test passed ✓")

landlock = ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1) >= 1
cc = shutil.which("cc") or shutil.which("gcc")
if not landlock or sandbox.machine() is None or not cc:
    why = ("no Landlock in this kernel" if not landlock else
           f"no system-call list for {platform.machine()} yet" if sandbox.machine() is None else
           "no C compiler")
    print(f"\nSandbox tests passed ✓ (the stand-in tests skipped: {why})")
    raise SystemExit(0)

HOSTILE = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    const char *a = getenv("ENSIGN_HOSTILE"), *target = getenv("ENSIGN_TARGET");
    int r = -1;
    if (!a) return 3;
    if (!strcmp(a, "read"))   r = open(target, O_RDONLY);
    if (!strcmp(a, "write"))  r = open(target, O_WRONLY | O_CREAT, 0600);
    if (!strcmp(a, "socket")) r = socket(AF_INET, SOCK_STREAM, 0);
    if (!strcmp(a, "unix"))   r = socket(AF_UNIX, SOCK_STREAM, 0);
    if (!strcmp(a, "exec"))   { char *av[] = {"sh", "-c", "true", 0}; r = execv("/bin/sh", av); }
    if (!strcmp(a, "fork"))   r = fork();
    if (!strcmp(a, "ptrace")) r = (int)ptrace(PTRACE_ATTACH, getppid(), 0, 0);
    if (!strcmp(a, "tiocsti")) { char c = '#'; r = ioctl(atoi(target), TIOCSTI, &c); }
    if (!strcmp(a, "isatty")) return isatty(atoi(target)) ? 10 : 11;   /* by exit status: */
                                                    /* the terminal may be its stdout */
    if (!strcmp(a, "prlimit")) { struct rlimit l = {0, 0}; r = prlimit(atoi(target), RLIMIT_NOFILE, &l, 0); }
    if (!strcmp(a, "affinity")) { cpu_set_t c; r = sched_getaffinity(atoi(target), sizeof c, &c); }
    if (!strcmp(a, "prlimit-self")) { struct rlimit l; r = prlimit(0, RLIMIT_NOFILE, 0, &l); }
    if (!strcmp(a, "utime"))  r = utimensat(AT_FDCWD, target, 0, 0);
    printf("%s\n", r >= 0 ? "WORKED" : "refused");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as d:
    exe = Path(d, "hostile")
    Path(d, "hostile.c").write_text(HOSTILE)
    subprocess.run([cc, "-O2", "-o", str(exe), str(Path(d, "hostile.c"))], check=True)
    secret = Path(d, "secret")
    secret.write_text("NOT A REAL KEY\n")
    sigs = Path(d, "sigs")
    sigs.mkdir()
    tmp = Path(d, "tmp")
    tmp.mkdir()

    # --- what a program inside can and can't do, under Ensign's own rules -------------------
    base = [str(exe), f"--database={sigs}", f"--tempdir={tmp}"]
    # As root, clamscan always runs as another user (clamscan_user(): 'clamav'),
    # and the sandbox refuses to run it as root: with root's capabilities, it
    # could type into a terminal it doesn't hold. So as root, the stand-in
    # runs as nobody, which needs to reach the stand-in and its folders.
    run_as = None
    if os.geteuid() == 0:
        refused = subprocess.run(clamd_mod._command(base, [], None)[0], capture_output=True, text=True,
                                 env=dict(os.environ, ENSIGN_HOSTILE="read", ENSIGN_TARGET=str(secret)))
        assert refused.returncode == sandbox.FAILED and refused.stdout == "", \
            f"ran a program as root (no user to switch to): {refused.returncode} {refused.stdout!r}"
        assert "as root" in refused.stderr, refused.stderr
        run_as = (65534, 65534)
        os.chmod(d, 0o755)
        os.chown(tmp, *run_as)
    wrapped, kwargs = clamd_mod._command(base, [], run_as)
    assert not kwargs

    def attempt(action: str, target: str = "") -> str:
        env = dict(os.environ, ENSIGN_HOSTILE=action, ENSIGN_TARGET=target)
        done = subprocess.run(wrapped, capture_output=True, text=True, env=env)
        if done.returncode == -31:   # SIGSYS: seccomp ended it
            return "killed"
        assert done.returncode == 0, (action, done.returncode, done.stderr)
        return done.stdout.strip()

    assert attempt("read", str(secret)) == "refused", "read a file it wasn't given"
    assert attempt("write", str(Path(d, "planted"))) == "refused", "wrote outside its temporary folder"
    assert not Path(d, "planted").exists()
    assert attempt("socket") == "killed", "opened a network socket"
    assert attempt("unix") == "killed", "opened a Unix socket"
    assert attempt("exec") == "refused", "ran another program"
    assert attempt("fork") == "killed", "started a process"
    assert attempt("ptrace") == "killed", "traced its parent"
    assert attempt("write", str(tmp / "ok")) == "WORKED", "its temporary folder is writable"
    assert attempt("read", str(sigs)) != "killed"
    # Setting a file's times: refused ("not permitted"), never allowed and
    # never a kill. ClamAV's RAR library sets them on each file it unpacks;
    # Landlock doesn't cover timestamps, so allowed it could change the dates
    # on any file clamscan's user owns.
    assert attempt("utime", str(tmp / "ok")) == "refused", \
        "setting a file's times (utimensat) wasn't answered 'not permitted'"
    before = secret.stat().st_mtime_ns
    assert attempt("utime", str(secret)) == "refused", "set the times of a file outside its folders"
    assert secret.stat().st_mtime_ns == before
    print("stand-in test passed ✓")

    # --- it can change only its own limits ---------------------------------------------------
    other = subprocess.Popen(["sleep", "30"])   # another process of the same user
    try:
        assert attempt("prlimit", str(other.pid)) == "killed", \
            "changed another process's limits (prlimit64 allowed whatever its pid)"
        limits = Path(f"/proc/{other.pid}/limits").read_text()
        assert "Max open files            0" not in limits, "the other process's limit was changed"
    finally:
        other.kill()
        other.wait()
        assert attempt("affinity", str(other.pid)) == "killed", \
            "read another process's CPU affinity (sched_getaffinity allowed whatever its pid)"
    assert attempt("prlimit-self") == "WORKED", "it can still read its own limits"
    assert attempt("affinity", "0") == "WORKED", "it can still read its own CPU affinity"
    print("own-limits-only test passed ✓")

    # --- it holds no terminal, even when Ensign was started from one -------------------------
    # With one, it could change the terminal's settings (turn echo off, say).
    def holds_terminal_on(fd: int) -> bool:
        """Started with a terminal on stdin, stdout or stderr: is it still one inside?"""
        master, slave = os.openpty()
        env = dict(os.environ, ENSIGN_HOSTILE="isatty", ENSIGN_TARGET=str(fd))
        streams = [subprocess.DEVNULL, subprocess.DEVNULL, subprocess.DEVNULL]
        streams[fd] = slave
        try:
            done = subprocess.run(wrapped, stdin=streams[0], stdout=streams[1],
                                  stderr=streams[2], env=env)
        finally:
            os.close(slave)
            os.close(master)
        assert done.returncode in (10, 11), (fd, done.returncode)
        return done.returncode == 10

    for fd in (0, 1, 2):
        assert not holds_terminal_on(fd), \
            f"holds a terminal on fd {fd} (it can change the terminal's settings)"
    print("no-terminal-held test passed ✓")

    # --- it can't type into the terminal Ensign was started from ------------------------------
    # TIOCSTI types into a terminal: from inside, that's a command for the shell after
    # Ensign exits. Started the way a terminal starts Ensign: a session whose controlling
    # terminal is a pty, with the pty as stdin.
    legacy = Path("/proc/sys/dev/tty/legacy_tiocsti")
    if legacy.exists() and legacy.read_text().strip() == "0":
        print("no-terminal-typing test skipped: this kernel refuses TIOCSTI to everyone")
    else:
        import fcntl
        import termios

        def from_terminal(fd_text: str) -> tuple[str, bytes]:
            master, slave = os.openpty()
            starter = ("import subprocess, sys\n"
                       "fd = int(sys.argv[1])\n"
                       "r = subprocess.run(sys.argv[2:], pass_fds=[fd], capture_output=True, text=True)\n"
                       "print('killed' if r.returncode == -31 else r.stdout.strip())\n")
            env = dict(os.environ, ENSIGN_HOSTILE="tiocsti",
                       ENSIGN_TARGET=str(slave) if fd_text == "slave" else fd_text)
            try:
                done = subprocess.run(
                    [sys.executable, "-I", "-c", starter, str(slave), *wrapped],
                    stdin=slave, capture_output=True, text=True, env=env, pass_fds=[slave],
                    start_new_session=True,
                    preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
                os.set_blocking(master, False)
                try:
                    typed = os.read(master, 4096)
                except (BlockingIOError, OSError):
                    typed = b""
            finally:
                os.close(slave)
                os.close(master)
            return done.stdout.strip(), typed

        said, typed = from_terminal("0")
        assert said != "WORKED" and b"#" not in typed, \
            f"typed into the terminal it inherited as stdin ({said}, {typed!r})"
        said, typed = from_terminal("slave")
        assert said != "WORKED" and b"#" not in typed, \
            f"typed into the terminal through another descriptor: still in its session ({said}, {typed!r})"
        print("no-terminal-typing test passed ✓")

    # --- a file on disk it's handed is readable through its descriptor only ----------------
    given = Path(d, "given.bin")
    given.write_text("data\n")
    fd = os.open(given, os.O_RDONLY)
    try:
        wrapped, _ = clamd_mod._command(base, [f"/proc/self/fd/{fd}"], run_as, [fd])
        assert f"--read-fd={fd}" not in wrapped and "--read-fd" in wrapped, wrapped
        env = dict(os.environ, ENSIGN_HOSTILE="read", ENSIGN_TARGET=str(given))
        done = subprocess.run(wrapped, capture_output=True, text=True, env=env, pass_fds=[fd])
        assert done.stdout.strip() == "WORKED", (done.stdout, done.stderr)
        env["ENSIGN_TARGET"] = str(secret)
        done = subprocess.run(wrapped, capture_output=True, text=True, env=env, pass_fds=[fd])
        assert done.stdout.strip() == "refused", "a file it's handed opens nothing else"
    finally:
        os.close(fd)
    print("handed-file test passed ✓")

    # --- with --allow-no-landlock, Landlock is still applied where it exists ---------------
    clamd_mod.LANDLOCK_OPTIONAL = True
    try:
        wrapped, _ = clamd_mod._command(base, [], run_as)
    finally:
        clamd_mod.LANDLOCK_OPTIONAL = False
    assert "--landlock-optional" in wrapped
    assert attempt("read", str(secret)) == "refused", "the opt-out turned Landlock off"
    print("opt-out-with-landlock test passed ✓")

    # --- a kernel without Landlock: faked by a filter that answers "no such call" ----------
    Path(d, "nolandlock.c").write_text(r"""
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 444, 0, 1),   /* landlock_create_ruleset */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    if (argc < 2 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p))
        return 99;
    execv(argv[1], argv + 1);
    return 98;
}
""")
    old_kernel = str(Path(d, "nolandlock"))
    subprocess.run([cc, "-O2", "-o", old_kernel, str(Path(d, "nolandlock.c"))], check=True)

    def on_old_kernel(optional: bool, action: str, target: str = ""):
        clamd_mod.LANDLOCK_OPTIONAL = optional
        try:
            argv, _ = clamd_mod._command(base, [], run_as)
        finally:
            clamd_mod.LANDLOCK_OPTIONAL = False
        env = dict(os.environ, ENSIGN_HOSTILE=action, ENSIGN_TARGET=target)
        return subprocess.run([old_kernel, *argv], capture_output=True, text=True, env=env)

    done = on_old_kernel(False, "read", str(secret))
    assert done.returncode == sandbox.FAILED and "Landlock isn't available" in done.stderr, done
    assert done.stdout == "", "nothing runs without Landlock unless asked"
    done = on_old_kernel(True, "read", str(secret))
    assert done.returncode == 0 and done.stdout.strip() == "WORKED", done   # no Landlock: it can read
    assert on_old_kernel(True, "socket").returncode == -31, "the system calls are still limited"
    assert on_old_kernel(True, "ptrace").returncode == -31
    print("no-Landlock test passed ✓")

    # --- a clamscan the sandbox kills before it reports anything: two runs, then errors ----
    files = []
    for i in range(6):
        p = Path(d, f"f{i}.bin")
        p.write_text(f"{i}\n")
        files.append(os.open(p, os.O_RDONLY))
    runs = []
    real_run_once, real_find = clamd_mod._run_once, clamd_mod.find_clamscan

    def counting(*args, **kwargs):
        runs.append(1)
        return real_run_once(*args, **kwargs)
    clamd_mod._run_once = counting
    clamd_mod.find_clamscan = lambda: (str(exe), None)
    os.environ["ENSIGN_HOSTILE"] = "socket"   # dies at once, before reporting any file
    try:
        got = clamd_mod.scan_fds_with_clamscan(files, DEFAULT_LIMITS, run_as)
    finally:
        clamd_mod._run_once, clamd_mod.find_clamscan = real_run_once, real_find
        del os.environ["ENSIGN_HOSTILE"]
        for fd in files:
            os.close(fd)
    assert len(runs) == 4, f"stopped after two runs in each of the two passes, not one per file: {len(runs)}"
    assert all(o.status is ScanStatus.ERROR for o in got.values()), got
    statuses = [o.raw for o in got.values()]
    assert sum("stopped while scanning this file" in r for r in statuses) == 1, statuses
    assert sum("stopped it before it scanned anything, twice" in r for r in statuses) == 5, statuses
    print("sandbox-death test passed ✓")

print("\nAll sandbox tests passed ✓")

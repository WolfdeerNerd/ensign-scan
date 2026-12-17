"""The sandbox clamscan runs in.

clamscan parses files that may have been made to attack it, and ClamAV ships
security fixes for its parsers several times a year. So Ensign doesn't start
clamscan directly: it starts this file as a small program of its own, which
locks itself down and then becomes clamscan (exec). From then on clamscan:

  * can read only the system's own folders (/usr, /etc, ...), its signature
    folder, and the files it's handed (Landlock);
  * can write only its own temporary folder for this run (Landlock);
  * can run only itself (Landlock: nothing else may be executed);
  * can make only the system calls clamscan needs (seccomp). Anything else,
    such as opening a network connection, starting another program or
    process, or tracing one, ends it at once;
  * can't gain privileges (no-new-privs), and leaves no core dump of what
    it was reading.

If any of that can't be applied, nothing runs: this program exits with
FAILED (125) and says why on stderr, and Ensign records the files as not
scanned. Never unsandboxed, never "clean". The one exception is asked for:
with --landlock-optional (Ensign's --allow-no-landlock), a kernel without
Landlock runs clamscan with everything else above but the first three.

Under sudo, clamscan runs as the `clamav` user. The rules are built while
this program is still root (so clamav never needs to read Ensign's own
files), then it drops to clamav, then locks down.

This file is run as a script (`python3 -I -S sandbox.py ...`) and uses the
standard library only. Ensign itself uses command() and FAILED.

The YARA pass uses the same lockdown in another way: its child process calls
lock_down_here() on itself, after loading its rules and before reading any of
the file, and never runs another program (see that function).

    sandbox.py [--read PATH]... [--read-fd N]... [--write PATH]...
               [--exec PATH]... [--user UID:GID] [--landlock-optional]
               -- PROGRAM [ARG]...
"""
from __future__ import annotations

import os
import struct
import sys

FAILED = 125   # the exit code when the sandbox couldn't be applied

# The system calls clamscan may make, on x86_64. Measured with strace over
# ClamAV 1.5.5 (in-memory batches, --debug, stdin, by path, test
# signatures): 34 calls. ClamAV 1.5.4 with the full official signatures ran
# under this list with identical results, but wasn't traced. The rest are the C library's alternatives
# for the same jobs, so a different glibc or kernel doesn't end every scan.
# Nothing here opens a connection, starts a process or program (execve is
# only for clamscan's own start: Landlock lets nothing else be executed),
# or touches another process: the calls in _SELF_ONLY are allowed only for
# the process itself (their first argument, a process ID, is 0).
_X86_64 = {
    "read": 0, "write": 1, "close": 3, "fstat": 5, "lseek": 8, "mmap": 9, "mprotect": 10,
    "munmap": 11, "brk": 12, "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15,
    "ioctl": 16, "pread64": 17, "pwrite64": 18, "readv": 19, "writev": 20, "access": 21,
    "sched_yield": 24, "mremap": 25, "madvise": 28, "dup": 32, "dup2": 33, "nanosleep": 35,
    "getpid": 39, "execve": 59, "exit": 60, "uname": 63, "fcntl": 72, "ftruncate": 77,
    "getdents": 78, "getcwd": 79, "rename": 82, "mkdir": 83, "rmdir": 84, "unlink": 87,
    "readlink": 89, "chmod": 90, "fchmod": 91, "umask": 95, "gettimeofday": 96, "getrlimit": 97,
    "getuid": 102, "getgid": 104, "geteuid": 107, "getegid": 108, "sigaltstack": 131,
    "arch_prctl": 158, "gettid": 186, "time": 201, "futex": 202, "sched_getaffinity": 204,
    "getdents64": 217, "set_tid_address": 218, "clock_gettime": 228, "clock_getres": 229,
    "clock_nanosleep": 230, "exit_group": 231, "openat": 257, "mkdirat": 258, "newfstatat": 262,
    "unlinkat": 263, "renameat": 264, "readlinkat": 267, "fchmodat": 268, "faccessat": 269,
    "set_robust_list": 273, "dup3": 292, "prlimit64": 302, "getrandom": 318, "statx": 332,
    "rseq": 334, "faccessat2": 439,
}
# The same calls on 64-bit ARM. Its kernel has only the newer form of some
# (openat, not open; unlinkat, not unlink or rmdir; ...), and its own numbers.
# Not traced on ARM: these are the x86_64 list's calls by name, and the
# tests run real clamscan through it on an ARM machine.
_AARCH64 = {
    "read": 63, "write": 64, "close": 57, "fstat": 80, "lseek": 62, "mmap": 222, "mprotect": 226,
    "munmap": 215, "brk": 214, "rt_sigaction": 134, "rt_sigprocmask": 135, "rt_sigreturn": 139,
    "ioctl": 29, "pread64": 67, "pwrite64": 68, "readv": 65, "writev": 66,
    "sched_yield": 124, "mremap": 216, "madvise": 233, "dup": 23, "nanosleep": 101,
    "getpid": 172, "execve": 221, "exit": 93, "uname": 160, "fcntl": 25, "ftruncate": 46,
    "getcwd": 17, "fchmod": 52, "umask": 166, "gettimeofday": 169, "getrlimit": 163,
    "getuid": 174, "getgid": 176, "geteuid": 175, "getegid": 177, "sigaltstack": 132,
    "gettid": 178, "futex": 98, "sched_getaffinity": 123,
    "getdents64": 61, "set_tid_address": 96, "clock_gettime": 113, "clock_getres": 114,
    "clock_nanosleep": 115, "exit_group": 94, "openat": 56, "mkdirat": 34, "newfstatat": 79,
    "unlinkat": 35, "renameat": 38, "renameat2": 276, "readlinkat": 78, "fchmodat": 53,
    "faccessat": 48, "set_robust_list": 99, "dup3": 24, "prlimit64": 261, "getrandom": 278,
    "statx": 291, "rseq": 293, "faccessat2": 439,
}
# Calls whose first argument is a process ID: allowed only with 0 (this
# process). With another, prlimit64 sets that process's limits, and
# sched_getaffinity reads which CPUs it may run on.
_SELF_ONLY = ("prlimit64", "sched_getaffinity")
# Calls clamscan makes but doesn't need: answered "not permitted" (EPERM)
# instead of allowed or ended. ClamAV's RAR library sets the times of each
# file it unpacks into its temporary folder (utimensat). Allowed, the call
# would be a power over the user's files: Landlock doesn't cover timestamps,
# so a clamscan a crafted file took over could change the dates on any file
# its user owns. Refused, clamscan carries on: its results over a set of RAR
# archives (plain, solid, nested, encrypted, multi-volume, self-extracting)
# were identical with the call refused by strace (ClamAV 1.5.4). The rest
# are the C library's older forms of the same call. A refusal is quiet, so
# syscall_list_test.py scans a RAR under the real sandbox and fails if
# what's inside isn't found: a ClamAV that gave up on the refusal would
# otherwise say "OK".
_REFUSED = {
    "x86_64": {"utime": 132, "utimes": 235, "futimesat": 261, "utimensat": 280},
    "aarch64": {"utimensat": 88},
}
_ARCHES = {   # machine -> (AUDIT_ARCH_*, calls)
    "x86_64": (0xC000003E, _X86_64),
    "aarch64": (0xC00000B7, _AARCH64),
}

# The system calls the YARA child may make once it has locked itself down
# (lock_down_here), by name; the numbers come from the tables above. Traced
# with strace on x86_64 (Python 3.13, yara-x 1.25.0): a scan of a file by
# its /proc/self/fd path made 11 different calls. The rest are the C
# library's and Python's alternatives for the same jobs (fstat for statx,
# brk for mmap, ...). Compared with clamscan's list, it has no execve (it
# runs no program), no ioctl, and no call whose job is to rename, delete,
# make a folder or change a file's permissions. openat is on it, which can
# open a file for writing or create one; Landlock refuses that, since the
# child may write nothing.
_YARA_CALLS = (
    "read", "write", "readv", "writev", "close", "fstat", "newfstatat", "statx", "lseek",
    "pread64", "openat", "mmap", "mprotect", "munmap", "mremap", "madvise", "brk",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "futex", "sched_yield",
    "getpid", "gettid", "clock_gettime", "nanosleep", "clock_nanosleep", "getrandom",
    "prlimit64", "sched_getaffinity", "exit", "exit_group",
)

# The personal-information check's child (personal.py), after it locks itself
# down: it reads the file through the descriptor it was given and writes its
# answer to stdout, nothing else. No call that names a file is on it (no
# openat, no stat family, no unlink...): with no way to name one, it can't
# open, create, change or look up a file, so seccomp alone keeps it to the
# descriptors it holds, with or without Landlock. No ioctl either.
_READER_CALLS = (
    "read", "write", "readv", "writev", "close", "lseek", "pread64",
    "mmap", "mprotect", "munmap", "mremap", "madvise", "brk",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "futex", "sched_yield",
    "getpid", "gettid", "clock_gettime", "nanosleep", "clock_nanosleep", "getrandom",
    "exit", "exit_group",
)

# The folders clamscan reads besides its signatures: its program, its
# libraries, and the system files the C library reads (/etc/ld.so.cache,
# /etc/localtime, ...).
SYSTEM_READS = ("/usr", "/lib", "/lib64", "/etc")


# --- used by Ensign ------------------------------------------------------------

def landlock_abi() -> int:
    """The Landlock version this kernel offers, or 0 if it has none (too old,
    turned off, or blocked, as some containers do)."""
    import ctypes
    try:
        abi = ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1)
    except (OSError, AttributeError):
        return 0
    return max(abi, 0)


def machine() -> str | None:
    """This CPU's name if the sandbox has a list of system calls for it, else None."""
    import platform
    name = platform.machine()
    return name if name in _ARCHES else None


def interpreter(program: str) -> str | None:
    """The dynamic loader `program` names (its ELF PT_INTERP), resolved; None
    for a static program. It has to be executable inside the sandbox too."""
    try:
        with open(program, "rb") as f:
            head = f.read(64)
            if head[:4] != b"\x7fELF" or head[4] != 2:   # 64-bit ELF only
                return None
            little = head[5] == 1
            fmt = "<" if little else ">"
            phoff, = struct.unpack_from(fmt + "Q", head, 32)
            phentsize, phnum = struct.unpack_from(fmt + "HH", head, 54)
            f.seek(phoff)
            table = f.read(phentsize * phnum)
            for i in range(phnum):
                ptype, = struct.unpack_from(fmt + "I", table, i * phentsize)
                if ptype == 3:   # PT_INTERP
                    offset, = struct.unpack_from(fmt + "Q", table, i * phentsize + 8)
                    size, = struct.unpack_from(fmt + "Q", table, i * phentsize + 32)
                    f.seek(offset)
                    path = f.read(size).rstrip(b"\0").decode("ascii", "replace")
                    return os.path.realpath(path)
    except (OSError, struct.error):
        return None
    return None


def command(argv: list[str], *, reads=(), read_fds=(), writes=(), user=None,
            landlock_optional=False) -> list[str]:
    """`argv` (clamscan's command line) wrapped in the sandbox. `reads`:
    folders or files it may read besides the system's own; `read_fds`:
    open files it's handed that it opens again by path (/proc/self/fd/N of
    a file on disk); `writes`: its temporary folder; `user`: (uid, gid) to
    run as. The program itself and its loader may be executed, nothing else.
    `landlock_optional`: on a kernel without Landlock, run with the rest."""
    program = os.path.realpath(argv[0])
    out = [sys.executable, "-I", "-S", os.path.abspath(__file__)]
    for path in (*SYSTEM_READS, *reads):
        if os.path.exists(path):
            out += ["--read", path]
    for fd in read_fds:
        out += ["--read-fd", str(fd)]
    for path in writes:
        out += ["--write", path]
    out += ["--exec", program]
    loader = interpreter(program)
    if loader:
        out += ["--exec", loader]
    if user is not None:
        out += ["--user", f"{user[0]}:{user[1]}"]
    if landlock_optional:
        out += ["--landlock-optional"]
    return out + ["--", program, *argv[1:]]


# --- the program ---------------------------------------------------------------

# What a failure stops, for its message: lock_down_here() sets it for the
# YARA child. Each process sets it once, before anything can fail.
_RUNNING = "clamscan"


def _fail(why: str) -> None:
    sys.stderr.write(f"ensign sandbox: {why}; {_RUNNING} was not run\n")
    sys.stderr.flush()
    os._exit(FAILED)


def _main(args: list[str]) -> None:   # noqa: C901 -- one straight line of steps
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)

    def err() -> str:
        return os.strerror(ctypes.get_errno())

    reads, read_fds, writes, execs, user, landlock_optional = [], [], [], [], None, False
    try:
        split = args.index("--")
    except ValueError:
        _fail("no program given")
    options, program = args[:split], args[split + 1:]
    if not program:
        _fail("no program given")
    if "--landlock-optional" in options:
        options = [o for o in options if o != "--landlock-optional"]
        landlock_optional = True
    i = 0
    while i < len(options):
        flag, value = options[i], options[i + 1] if i + 1 < len(options) else None
        if value is None:
            _fail(f"{flag} needs a value")
        if flag == "--read":
            reads.append(value)
        elif flag == "--read-fd":
            read_fds.append(int(value))
        elif flag == "--write":
            writes.append(value)
        elif flag == "--exec":
            execs.append(value)
        elif flag == "--user":
            uid, _, gid = value.partition(":")
            user = (int(uid), int(gid))
        else:
            _fail(f"unknown option {flag}")
        i += 2

    # Never as root: with root's capabilities a program can type into a
    # terminal it doesn't hold (TIOCSTI) and ignore file permissions. Ensign
    # always passes another user under sudo (clamscan_user()); this makes a
    # caller that forgot fail, not run it as root.
    if 0 in os.getresuid() and (user is None or user[0] == 0):
        _fail("won't run a program as root: no other user to switch to")

    # Landlock: build the ruleset while still the user who started this.
    create, restrict = 444, 446   # the same numbers on every architecture
    abi = libc.syscall(create, None, 0, 1)
    if abi < 1 and not landlock_optional:
        _fail("Landlock isn't available in this kernel")
    ruleset = -1
    if abi >= 1:
        ruleset = _landlock(libc, abi, err, reads, read_fds, writes, execs)

    _lock_down(libc, err, ruleset, restrict, user, program)


def _landlock(libc, abi, err, reads, read_fds, writes, execs) -> int:
    """The Landlock ruleset, with every rule added; not yet applied."""
    create, add = 444, 445
    execute, write_file, read_file, read_dir = 1 << 0, 1 << 1, 1 << 2, 1 << 3
    handled = (1 << 13) - 1
    if abi >= 2:
        handled |= 1 << 13   # REFER
    if abi >= 3:
        handled |= 1 << 14   # TRUNCATE
    if abi >= 5:
        handled |= 1 << 15   # IOCTL_DEV
    file_rights = execute | write_file | read_file | (1 << 14 if abi >= 3 else 0) | (1 << 15 if abi >= 5 else 0)
    ruleset = libc.syscall(create, struct.pack("Q", handled), 8, 0)
    if ruleset < 0:
        _fail(f"couldn't create a Landlock ruleset ({err()})")

    def allow_fd(fd: int, access: int, what: str) -> None:
        import stat as st
        if not st.S_ISDIR(os.fstat(fd).st_mode):
            access &= file_rights   # a file can only carry file rights
        if libc.syscall(add, ruleset, 1, struct.pack("=QI", access, fd), 0) < 0:
            _fail(f"couldn't allow {what} ({err()})")

    def allow(path: str, access: int) -> None:
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError as exc:
            _fail(f"couldn't open {path} ({exc.strerror})")
        allow_fd(fd, access, path)
        os.close(fd)

    for path in reads:
        allow(path, read_file | read_dir)
    for fd in read_fds:
        allow_fd(fd, read_file, f"file descriptor {fd}")   # that very file, not whatever its path holds later
    for path in writes:
        allow(path, handled & ~execute)
    for path in execs:
        allow(path, execute | read_file)
    return ruleset


def _lock_down(libc, err, ruleset, restrict, user, program) -> None:
    """The system-call filter, the user switch, and the rest; then exec."""
    import platform
    arch = _ARCHES.get(platform.machine())
    if arch is None:
        _fail(f"no list of allowed system calls for {platform.machine()} yet")
    _confine(libc, err, ruleset, restrict, user, arch[0], arch[1],
             refused=_REFUSED[platform.machine()])
    try:
        os.execv(program[0], program)
    except OSError as exc:
        _fail(f"couldn't start {program[0]} ({exc.strerror})")


def _confine(libc, err, ruleset, restrict, user, audit_arch, calls,   # noqa: C901
             no_capabilities=False, file_access=None, refused=None) -> None:
    """Everything but the exec, applied to this process: the terminal, the
    user switch, core dumps, no-new-privs, Landlock (`ruleset`, if >= 0),
    and last the system-call filter (`calls`: name -> number; `refused`:
    name -> number, answered "not permitted"). A `user` of
    (0, gid) stays root; with `no_capabilities`, every capability is dropped
    and checked gone. `file_access`: (uid, gid) whose permissions every file
    access is checked against (the filesystem identity), while the process
    itself keeps the user it has."""
    import ctypes
    import resource

    # seccomp: an allowlist; anything else kills the process, except the
    # calls in `refused`, which fail with "not permitted".
    self_only = sorted({calls[name] for name in _SELF_ONLY if name in calls})
    numbers = sorted(set(calls.values()) - set(self_only))
    refuse = sorted(set((refused or {}).values()))
    if set(refuse) & set(calls.values()):
        _fail("a system call is both allowed and refused")

    def insn(code: int, jt: int, jf: int, k: int) -> bytes:
        return struct.pack("HBBI", code, jt, jf, k)
    ld_abs, jeq, ret = 0x20, 0x15, 0x06
    allow_all, kill_process = 0x7FFF0000, 0x80000000
    not_permitted = 0x00050000 | 1   # SECCOMP_RET_ERRNO | EPERM
    plain, own, ref = len(numbers), len(self_only), len(refuse)
    answer = 1 if ref else 0   # the "not permitted" return, only when something is refused
    if plain + own + ref + 1 > 255:   # the longest jump below; a jump's offset is 8 bits
        _fail("too many system calls for one jump")
    prog = [insn(ld_abs, 0, 0, 4), insn(jeq, 1, 0, audit_arch), insn(ret, 0, 0, kill_process),
            insn(ld_abs, 0, 0, 0)]
    # Each "equal" jump lands past the instructions still to come before its
    # target: kill, then allow, then (if any call is refused) not permitted,
    # then the process-ID check.
    for n, nr in enumerate(numbers):
        prog.append(insn(jeq, plain + own + ref - n, 0, nr))        # to the allow
    for n, nr in enumerate(self_only):
        prog.append(insn(jeq, own + ref + answer - n + 1, 0, nr))   # to the process-ID check
    for n, nr in enumerate(refuse):
        prog.append(insn(jeq, ref - n + 1, 0, nr))                  # to "not permitted"
    prog += [insn(ret, 0, 0, kill_process), insn(ret, 0, 0, allow_all)]
    if ref:
        prog.append(insn(ret, 0, 0, not_permitted))
    # The process-ID check: the first argument (offset 16; its high half at 20,
    # little-endian on both CPUs) must be 0, this process.
    prog += [insn(ld_abs, 0, 0, 16), insn(jeq, 0, 2, 0), insn(ld_abs, 0, 0, 20), insn(jeq, 1, 0, 0),
             insn(ret, 0, 0, kill_process), insn(ret, 0, 0, allow_all)]
    code = ctypes.create_string_buffer(b"".join(prog))
    fprog = ctypes.create_string_buffer(struct.pack("HxxxxxxQ", len(prog), ctypes.addressof(code)))

    # No terminal. Landlock checks a file when it's opened, so a terminal
    # inherited from Ensign would stay usable inside, and TIOCSTI types into
    # it: a command for the shell after Ensign exits. A new session has no
    # controlling terminal (TIOCSTI then needs a privilege clamscan doesn't
    # have, and /dev/tty opens nothing), and a terminal on stdin, stdout or
    # stderr is swapped for /dev/null.
    try:
        os.setsid()
    except OSError as exc:
        _fail(f"couldn't leave the terminal's session ({exc.strerror})")
    null = None
    try:
        for fd in (0, 1, 2):
            if os.isatty(fd):
                if null is None:
                    null = os.open(os.devnull, os.O_RDWR)
                os.dup2(null, fd)
    except OSError as exc:
        _fail(f"couldn't put /dev/null in place of a terminal ({exc.strerror})")
    if null is not None and null > 2:
        os.close(null)

    # Drop to the user it runs as, for good.
    if user is not None and user[0] == 0:
        try:
            os.setgroups([])
            os.setresgid(user[1], user[1], user[1])
        except OSError as exc:
            _fail(f"couldn't switch to group {user[1]} ({exc.strerror})")
    elif user is not None:
        uid, gid = user
        try:
            os.setgroups([])
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
        except OSError as exc:
            _fail(f"couldn't switch to user {uid} ({exc.strerror})")
        if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups():
            _fail(f"still not only user {uid}")
        try:
            os.setuid(0)
        except PermissionError:
            pass
        else:
            _fail("could switch back to root after dropping it")

    if file_access is not None:
        # Only the filesystem identity: file permissions are checked as this
        # user, while the real and saved user stay what they were (root), so
        # this user's own processes can't signal the process (stop it, say,
        # or fake the sandbox ending it): Linux checks a signal against the
        # real and saved user. setfsuid() and setfsgid() report no error, so
        # each is asked again (an id of -1 changes nothing, and returns the
        # current one).
        fs_uid, fs_gid = file_access
        try:
            os.setgroups([])
        except OSError as exc:
            _fail(f"couldn't drop supplementary groups ({exc.strerror})")
        # User ids are unsigned 32-bit: as ctypes' default int, one past
        # 2**31 - 1 would read back negative and never match.
        for call in (libc.setfsuid, libc.setfsgid):
            call.argtypes, call.restype = [ctypes.c_uint32], ctypes.c_uint32
        unchanged = 0xFFFFFFFF   # (uid_t) -1
        libc.setfsgid(fs_gid)
        libc.setfsuid(fs_uid)
        if libc.setfsgid(unchanged) != fs_gid or libc.setfsuid(unchanged) != fs_uid:
            _fail(f"couldn't check file access as user {fs_uid}")

    if no_capabilities:
        # All three sets empty. capget then confirms it: a capability left
        # would let root, or anyone, past file permissions.
        # A writable header: the kernel writes its own version back into it
        # when it doesn't know the one given.
        header = ctypes.create_string_buffer(struct.pack("Ii", 0x20080522, 0), 8)   # version 3, this process
        if libc.capset(header, bytes(24)) != 0:
            _fail(f"couldn't drop capabilities ({err()})")
        got = ctypes.create_string_buffer(24)
        if libc.capget(header, got) != 0 or got.raw != bytes(24):
            _fail("capabilities are still held after dropping them")

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    pr_set_no_new_privs, pr_set_dumpable, pr_set_seccomp, seccomp_mode_filter = 38, 4, 22, 2
    if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
        _fail(f"couldn't set no-new-privs ({err()})")
    # Not dumpable: no core dump, and its own user can't attach to it
    # (ptrace) or write its memory, and so change its answer.
    pr_get_dumpable = 3
    if libc.prctl(pr_set_dumpable, 0, 0, 0, 0) != 0 or libc.prctl(pr_get_dumpable, 0, 0, 0, 0) != 0:
        _fail(f"couldn't make the process non-dumpable ({err()})")
    if ruleset >= 0:
        if libc.syscall(restrict, ruleset, 0) != 0:
            _fail(f"couldn't apply Landlock ({err()})")
        os.close(ruleset)
    if libc.prctl(pr_set_seccomp, seccomp_mode_filter, fprog, 0, 0) != 0:
        _fail(f"couldn't apply seccomp ({err()})")


def lock_down_here(read_fds: list[int], owner: tuple[int, int] | None = None) -> None:
    """Lock down this process, for good, and return: the YARA child calls it
    after loading its rules and before reading any of the file.

    Afterwards it can read only the open files in `read_fds` (each that very
    file, also by its /proc/self/fd path), write nothing, run nothing, and
    make only the calls in _YARA_CALLS; it has no capabilities, no terminal,
    no core dumps and no way to gain privileges. `owner`: (uid, gid) whose
    permissions every file access is checked against (under sudo, the file's
    owner); the process itself keeps its own user (root, with no
    capabilities), so the owner's processes can't signal it.

    Landlock is required: without it, the process could read and write any
    file its user can, and seccomp alone can't stop that (opening, reading
    and writing are calls it needs). So no Landlock means no lockdown, flag
    or not. Any step that fails ends the process with FAILED and the reason
    on stderr, like the launcher: it never goes on unconfined."""
    _lock_down_in_process("the YARA pass", _YARA_CALLS, read_fds, None, landlock_needed=True,
                          file_access=owner)


def lock_down_reader(user: tuple[int, int] | None = None) -> None:
    """Lock down this process, for good, and return: the personal-information
    check's child calls it after building its patterns and before reading
    any of the file.

    Afterwards it can make only the calls in _READER_CALLS, none of which
    names a file: it can use the descriptors it already holds (the file it
    was handed, its stdout and stderr) and nothing else, can't open, create, change or
    look up any file, and has no capabilities, no terminal, no core dumps
    and no way to gain privileges. `user` as for lock_down_here(); the check
    passes none, so under sudo it stays root, with no capabilities.

    Landlock, allowing no path at all, is a second layer where the kernel
    has it (Landlock doesn't stop reading a descriptor already open, so the
    file needn't be named, and a memory file couldn't be: Landlock refuses
    rules for one); without it, the list alone keeps the process
    from files. Any step that fails ends the process with FAILED and the
    reason on stderr."""
    _lock_down_in_process("the personal-information check", _READER_CALLS, [], user,
                          landlock_needed=False)


def _lock_down_in_process(running: str, names: tuple[str, ...], read_fds: list[int],
                          user: tuple[int, int] | None, *, landlock_needed: bool,
                          file_access: tuple[int, int] | None = None) -> None:
    import ctypes
    import platform
    global _RUNNING
    _RUNNING = running
    libc = ctypes.CDLL(None, use_errno=True)

    def err() -> str:
        return os.strerror(ctypes.get_errno())

    abi = landlock_abi()
    if abi < 1 and landlock_needed:
        _fail("Landlock isn't available in this kernel, and without it the process could read "
              "and write any file its user can")
    arch = _ARCHES.get(platform.machine())
    if arch is None:
        _fail(f"no list of allowed system calls for {platform.machine()} yet")
    calls = {name: arch[1][name] for name in names}
    ruleset = _landlock(libc, abi, err, [], list(read_fds), [], []) if abi >= 1 else -1
    _confine(libc, err, ruleset, 446, user, arch[0], calls, no_capabilities=True,
             file_access=file_access)


if __name__ == "__main__":
    try:
        _main(sys.argv[1:])
    except BaseException as exc:
        # Python's own exit for an uncaught error is 1, which is clamscan's
        # "found" code: said as the sandbox failing instead, by name only
        # (a traceback names files, and is no reason a person can act on).
        _fail(f"an unexpected error in the sandbox launcher ({type(exc).__name__})")

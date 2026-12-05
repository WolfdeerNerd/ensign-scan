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
_ARCHES = {   # machine -> (AUDIT_ARCH_*, calls)
    "x86_64": (0xC000003E, _X86_64),
    "aarch64": (0xC00000B7, _AARCH64),
}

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

def _fail(why: str) -> None:
    sys.stderr.write(f"ensign sandbox: {why}; clamscan was not run\n")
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


def _lock_down(libc, err, ruleset, restrict, user, program) -> None:   # noqa: C901
    """The system-call filter, the user switch, and the rest; then exec."""
    import ctypes
    import platform
    import resource

    # seccomp: an allowlist; anything else kills the process.
    arch = _ARCHES.get(platform.machine())
    if arch is None:
        _fail(f"no list of allowed system calls for {platform.machine()} yet")
    audit_arch, calls = arch
    self_only = sorted({calls[name] for name in _SELF_ONLY if name in calls})
    numbers = sorted(set(calls.values()) - set(self_only))

    def insn(code: int, jt: int, jf: int, k: int) -> bytes:
        return struct.pack("HBBI", code, jt, jf, k)
    ld_abs, jeq, ret = 0x20, 0x15, 0x06
    allow_all, kill_process = 0x7FFF0000, 0x80000000
    plain, own = len(numbers), len(self_only)
    if plain + own > 255:   # the longest jump below; a jump's offset is 8 bits
        _fail("too many system calls for one jump")
    prog = [insn(ld_abs, 0, 0, 4), insn(jeq, 1, 0, audit_arch), insn(ret, 0, 0, kill_process),
            insn(ld_abs, 0, 0, 0)]
    for n, nr in enumerate(numbers):
        prog.append(insn(jeq, plain + own - n, 0, nr))   # equal: jump to the allow below
    for n, nr in enumerate(self_only):
        prog.append(insn(jeq, own - n + 1, 0, nr))       # equal: jump to the process-ID check
    prog += [insn(ret, 0, 0, kill_process), insn(ret, 0, 0, allow_all)]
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

    # Drop to the user clamscan runs as, for good.
    if user is not None:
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

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    pr_set_no_new_privs, pr_set_dumpable, pr_set_seccomp, seccomp_mode_filter = 38, 4, 22, 2
    if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
        _fail(f"couldn't set no-new-privs ({err()})")
    libc.prctl(pr_set_dumpable, 0, 0, 0, 0)
    if ruleset >= 0:
        if libc.syscall(restrict, ruleset, 0) != 0:
            _fail(f"couldn't apply Landlock ({err()})")
        os.close(ruleset)
    if libc.prctl(pr_set_seccomp, seccomp_mode_filter, fprog, 0, 0) != 0:
        _fail(f"couldn't apply seccomp ({err()})")
    try:
        os.execv(program[0], program)
    except OSError as exc:
        _fail(f"couldn't start {program[0]} ({exc.strerror})")


if __name__ == "__main__":
    _main(sys.argv[1:])

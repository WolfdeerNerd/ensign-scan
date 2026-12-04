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
scanned. Never unsandboxed, never "clean".

Under sudo, clamscan runs as the `clamav` user. The rules are built while
this program is still root (so clamav never needs to read Ensign's own
files), then it drops to clamav, then locks down.

This file is run as a script (`python3 -I -S sandbox.py ...`) and uses the
standard library only. Ensign itself uses command() and FAILED.

    sandbox.py [--read PATH]... [--read-fd N]... [--write PATH]...
               [--exec PATH]... [--user UID:GID] -- PROGRAM [ARG]...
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
# or touches another process.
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
_ARCHES = {"x86_64": (0xC000003E, _X86_64)}   # machine -> (AUDIT_ARCH_*, calls)

# The folders clamscan reads besides its signatures: its program, its
# libraries, and the system files the C library reads (/etc/ld.so.cache,
# /etc/localtime, ...).
SYSTEM_READS = ("/usr", "/lib", "/lib64", "/etc")


# --- used by Ensign ------------------------------------------------------------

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


def command(argv: list[str], *, reads=(), read_fds=(), writes=(), user=None) -> list[str]:
    """`argv` (clamscan's command line) wrapped in the sandbox. `reads`:
    folders or files it may read besides the system's own; `read_fds`:
    open files it's handed that it opens again by path (/proc/self/fd/N of
    a file on disk); `writes`: its temporary folder; `user`: (uid, gid) to
    run as. The program itself and its loader may be executed, nothing else."""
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
    return out + ["--", program, *argv[1:]]


# --- the program ---------------------------------------------------------------

def _fail(why: str) -> None:
    sys.stderr.write(f"ensign sandbox: {why}; clamscan was not run\n")
    sys.stderr.flush()
    os._exit(FAILED)


def _main(args: list[str]) -> None:   # noqa: C901 -- one straight line of steps
    import ctypes
    import platform
    import resource

    libc = ctypes.CDLL(None, use_errno=True)

    def err() -> str:
        return os.strerror(ctypes.get_errno())

    reads, read_fds, writes, execs, user = [], [], [], [], None
    try:
        split = args.index("--")
    except ValueError:
        _fail("no program given")
    options, program = args[:split], args[split + 1:]
    if not program:
        _fail("no program given")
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
    create, add, restrict = 444, 445, 446   # the same numbers on every architecture
    abi = libc.syscall(create, None, 0, 1)
    if abi < 1:
        _fail("Landlock isn't available in this kernel")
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

    # seccomp: an allowlist; anything else kills the process.
    arch = _ARCHES.get(platform.machine())
    if arch is None:
        _fail(f"no list of allowed system calls for {platform.machine()} yet")
    audit_arch, calls = arch
    numbers = sorted(set(calls.values()))

    def insn(code: int, jt: int, jf: int, k: int) -> bytes:
        return struct.pack("HBBI", code, jt, jf, k)
    ld_abs, jeq, ret = 0x20, 0x15, 0x06
    allow_all, kill_process = 0x7FFF0000, 0x80000000
    prog = [insn(ld_abs, 0, 0, 4), insn(jeq, 1, 0, audit_arch), insn(ret, 0, 0, kill_process),
            insn(ld_abs, 0, 0, 0)]
    for n, nr in enumerate(numbers):
        prog.append(insn(jeq, len(numbers) - n, 0, nr))   # equal: jump to the allow at the end
    prog += [insn(ret, 0, 0, kill_process), insn(ret, 0, 0, allow_all)]
    code = ctypes.create_string_buffer(b"".join(prog))
    fprog = ctypes.create_string_buffer(struct.pack("HxxxxxxQ", len(prog), ctypes.addressof(code)))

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

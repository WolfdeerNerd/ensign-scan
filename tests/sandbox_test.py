"""The sandbox clamscan runs in (ensign_scan/sandbox.py).

  * a program inside it can't read a file it wasn't given, write outside its
    temporary folder, open a network or Unix socket, run another program,
    start a process or trace one; it can still write its temporary folder;
  * the rules are the ones Ensign itself builds (clamd._command), so this
    checks those, not a copy;
  * when the sandbox can't be applied, nothing runs (exit FAILED), and the
    files are errors, never "clean";
  * a clamscan the sandbox kills before it reports anything doesn't make
    Ensign rerun the batch once per file: after two such runs, every file
    left is an error;
  * the dynamic loader is found from the program itself.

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

landlock = ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1) >= 1
cc = shutil.which("cc") or shutil.which("gcc")
if not landlock or platform.machine() != "x86_64" or not cc:
    why = ("no Landlock in this kernel" if not landlock else
           f"no system-call list for {platform.machine()} yet" if platform.machine() != "x86_64" else
           "no C compiler")
    print(f"\nSandbox tests passed ✓ (the stand-in tests skipped: {why})")
    raise SystemExit(0)

HOSTILE = r"""
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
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
    wrapped, kwargs = clamd_mod._command(base, [], None)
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
    print("stand-in test passed ✓")

    # --- a file on disk it's handed is readable through its descriptor only ----------------
    given = Path(d, "given.bin")
    given.write_text("data\n")
    fd = os.open(given, os.O_RDONLY)
    try:
        wrapped, _ = clamd_mod._command(base, [f"/proc/self/fd/{fd}"], None, [fd])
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
        got = clamd_mod.scan_fds_with_clamscan(files, DEFAULT_LIMITS)
    finally:
        clamd_mod._run_once, clamd_mod.find_clamscan = real_run_once, real_find
        del os.environ["ENSIGN_HOSTILE"]
        for fd in files:
            os.close(fd)
    assert len(runs) == 2, f"stopped after two runs, not one per file: {len(runs)}"
    assert all(o.status is ScanStatus.ERROR for o in got.values()), got
    statuses = [o.raw for o in got.values()]
    assert sum("stopped while scanning this file" in r for r in statuses) == 1, statuses
    assert sum("stopped it before it scanned anything, twice" in r for r in statuses) == 5, statuses
    print("sandbox-death test passed ✓")

print("\nAll sandbox tests passed ✓")

"""Memory planned within the limit on Ensign's control group (memgroup.py).

A control group (cgroup) is the kernel's way of limiting a group of
processes: systemd's MemoryMax= sets one on a service or a scope, and a
container runs inside one. Past the limit the kernel reclaims, then kills,
inside the group, however much RAM the machine has free. Ensign plans how
many clamscans run at once, and how much a sweep or a handover holds in
memory, from free memory; it must use the group's limit when it's lower.

  * Live: where this test itself runs under a memory limit lower than the
    machine's RAM, memory_available() never says more than the limit.
  * Made-up group trees (cgroup v2, and v1's memory hierarchy): the tightest
    limit on the way up is used, memory.high counts as a limit, and what's
    left is the limit less the memory used there that can't be reclaimed.
  * A limit that can't be read is said, never taken as no limit; RAM is
    used then, and the run's plan says why.
  * memory_available() takes the smaller of RAM and the group's figures.
  * The clamscan plan line names the limit when there is one.

Run: python3 tests/memory_group_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import os  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import clamd  # noqa: E402

GiB = 2**30
failures = 0


def check(cond: bool, message: str) -> None:
    global failures
    if cond:
        print(f"  ok: {message}")
    else:
        failures += 1
        print(f"  FAIL: {message}")


# --- live: this process's own group --------------------------------------------------------
# Read independently of Ensign: the lowest memory limit on the way up from
# this process's group, in either cgroup version. Only plain cases: a
# mount at the hierarchy's root, as on an ordinary machine or container.
def own_limit() -> int | None:
    lowest = None
    lines = Path("/proc/self/cgroup").read_text().splitlines()
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    for line in lines:
        _, controllers, path = line.split(":", 2)
        for m in mounts:
            fstype, options = m[m.index("-") + 1], m[m.index("-") + 3]
            if m[3] != "/":
                continue
            if controllers == "" and fstype == "cgroup2":
                names = ("memory.max", "memory.high")
            elif "memory" in controllers.split(",") and fstype == "cgroup" and "memory" in options.split(","):
                names = ("memory.limit_in_bytes",)
            else:
                continue
            d = Path(m[4]) / path.lstrip("/")
            while True:
                for name in names:
                    try:
                        text = (d / name).read_text().strip()
                    except OSError:
                        continue
                    if text != "max":
                        lowest = int(text) if lowest is None else min(lowest, int(text))
                if d == Path(m[4]):
                    break
                d = d.parent
    return lowest


print("live: this process's own memory limit")
mem = clamd.memory_available()
limit = own_limit()
ram = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
if mem is None:
    check(False, "memory_available() gave nothing on this machine")
elif limit is None or limit >= ram:
    print(f"  skipped: no memory limit below RAM on this test's group (RAM {ram / GiB:.1f} GiB)")
else:
    check(mem[1] <= limit,
          f"Ensign plans with {mem[1] / GiB:.1f} GiB in all, and its group may use {limit / GiB:.1f} GiB")
    check(mem[0] <= limit,
          f"Ensign counts {mem[0] / GiB:.1f} GiB free, and its group may use {limit / GiB:.1f} GiB")

try:
    from ensign_scan import memgroup  # noqa: E402
except ImportError:
    memgroup = None
    check(False, "ensign_scan.memgroup exists (reads the group's limit)")

if memgroup is None:
    print(f"\n{failures} failure(s)")
    raise SystemExit(1)


# --- made-up group trees -------------------------------------------------------------------
def tree(base: Path, cgroup: str, mounts: list[tuple[str, str, str, str]],
         files: dict[str, str]) -> Path:
    """A fake /proc/self (cgroup, mountinfo) plus group folders. `mounts`:
    (mount root, mount point under base, fstype, super options). `files`:
    path under base -> content."""
    proc = base / "proc"
    proc.mkdir()
    (proc / "cgroup").write_text(cgroup)
    lines = []
    for i, (root, point, fstype, options) in enumerate(mounts):
        where = str(base / point).replace(" ", "\\040")
        lines.append(f"{30 + i} 1 0:{40 + i} {root} {where} rw,relatime shared:{i} - {fstype} cgroup {options}")
        (base / point).mkdir(parents=True, exist_ok=True)
    (proc / "mountinfo").write_text("\n".join(lines) + "\n")
    for rel, content in files.items():
        f = base / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
    return proc


def stat(inactive: int, key: str = "inactive_file") -> str:
    return f"anon 1\nfile 2\n{key} {inactive}\nactive_file 3\n"


V2 = [("/", "unified", "cgroup2", "rw")]


def v2_case(files: dict[str, str], cgroup: str = "0::/user.slice/run.scope\n",
            mounts=None, base_name: str = "g"):
    tmp = Path(tempfile.mkdtemp()) / base_name
    tmp.mkdir()
    proc = tree(tmp, cgroup, mounts or V2, files)
    return memgroup.group_limit(proc)


print("cgroup v2: the tightest limit on the way up")
g = v2_case({
    "unified/cgroup.controllers": "memory\n",
    "unified/user.slice/memory.max": f"{8 * GiB}\n",
    "unified/user.slice/memory.current": f"{5 * GiB}\n",
    "unified/user.slice/memory.stat": stat(1 * GiB),
    "unified/user.slice/run.scope/memory.max": "max\n",
    "unified/user.slice/run.scope/memory.high": "max\n",
    "unified/user.slice/run.scope/memory.current": f"{3 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.problem is None, f"no problem reading it ({g.problem})")
check(g.size == 8 * GiB, f"the parent's 8 GiB limit applies (got {g.size})")
check(g.free == 4 * GiB, f"left: 8 GiB less 4 GiB that can't be reclaimed there (got {g.free})")

print("cgroup v2: memory.high counts as a limit")
g = v2_case({
    "unified/user.slice/memory.max": f"{8 * GiB}\n",
    "unified/user.slice/memory.current": f"{5 * GiB}\n",
    "unified/user.slice/memory.stat": stat(1 * GiB),
    "unified/user.slice/run.scope/memory.max": "max\n",
    "unified/user.slice/run.scope/memory.high": f"{6 * GiB}\n",
    "unified/user.slice/run.scope/memory.current": f"{3 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.size == 6 * GiB, f"memory.high's 6 GiB applies (got {g.size})")
check(g.free == 3 * GiB, f"left: 6 GiB less 3 GiB (got {g.free})")

print("cgroup v2: no limit anywhere")
g = v2_case({
    "unified/user.slice/memory.max": "max\n",
    "unified/user.slice/memory.current": f"{5 * GiB}\n",
    "unified/user.slice/memory.stat": stat(0),
    "unified/user.slice/run.scope/memory.max": "max\n",
    "unified/user.slice/run.scope/memory.current": f"{1 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.problem is None and g.size is None and g.free is None, f"none found, none made up (got {g})")

print("cgroup v2: a group without the memory controller has no limit files")
g = v2_case({"unified/user.slice/run.scope/cgroup.procs": "1\n"})
check(g.problem is None and g.size is None, f"no files, no limit, no problem (got {g})")

print("cgroup v2: used memory over the limit leaves nothing, never a negative")
g = v2_case({
    "unified/user.slice/run.scope/memory.max": f"{2 * GiB}\n",
    "unified/user.slice/run.scope/memory.current": f"{3 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.free == 0, f"0 left (got {g.free})")

print("cgroup v2: a mount point with a space in its name (mountinfo writes it as \\040)")
g = v2_case({
    "unified/user.slice/run.scope/memory.max": f"{2 * GiB}\n",
    "unified/user.slice/run.scope/memory.current": f"{1 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
}, base_name="with space")
check(g.problem is None and g.size == 2 * GiB, f"found (got {g})")

print("cgroup v1 (a memory hierarchy beside an empty v2 one, as in some containers)")
tmp = Path(tempfile.mkdtemp())
proc = tree(tmp, "4:memory:/a/b\n1:cpu:/\n0::/\n",
            [("/", "memory", "cgroup", "rw,memory"), ("/", "cpu", "cgroup", "rw,cpu"),
             ("/", "unified", "cgroup2", "rw")],
            {"memory/memory.limit_in_bytes": "9223372036854771712\n",
             "memory/memory.usage_in_bytes": f"{20 * GiB}\n",
             "memory/memory.stat": stat(0, "total_inactive_file"),
             "memory/a/memory.limit_in_bytes": "9223372036854771712\n",
             "memory/a/memory.usage_in_bytes": f"{3 * GiB}\n",
             "memory/a/memory.stat": stat(0, "total_inactive_file"),
             "memory/a/b/memory.limit_in_bytes": f"{6 * GiB}\n",
             "memory/a/b/memory.usage_in_bytes": f"{2 * GiB}\n",
             "memory/a/b/memory.stat": stat(GiB // 2, "total_inactive_file"),
             "cpu/memory.limit_in_bytes": f"{1 * GiB}\n"})   # not the memory hierarchy: ignored
g = memgroup.group_limit(proc)
check(g.problem is None, f"no problem ({g.problem})")
check(g.size == 6 * GiB, f"the 6 GiB limit (got {g.size})")
check(g.free == 6 * GiB - (2 * GiB - GiB // 2), f"left: 6 GiB less 1.5 GiB (got {g.free})")

print("a mount of only part of the hierarchy: the path is taken relative to its root")
tmp = Path(tempfile.mkdtemp())
proc = tree(tmp, "0::/outer/inner\n", [("/outer", "unified", "cgroup2", "rw")],
            {"unified/inner/memory.max": f"{3 * GiB}\n",
             "unified/inner/memory.current": f"{1 * GiB}\n",
             "unified/inner/memory.stat": stat(0)})
g = memgroup.group_limit(proc)
check(g.problem is None and g.size == 3 * GiB, f"found under the mount's root (got {g})")

# --- what can't be read is said ------------------------------------------------------------
print("a limit that can't be read is a problem, never no limit")
g = v2_case({
    "unified/user.slice/run.scope/memory.max": "lots\n",
    "unified/user.slice/run.scope/memory.current": f"{1 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.problem is not None and "memory.max" in g.problem and g.size is None,
      f"malformed memory.max is said (got {g})")

g = v2_case({
    "unified/user.slice/run.scope/memory.max": f"{2 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": stat(0),
})
check(g.problem is not None and "memory.current" in g.problem, f"a limit with no usage is said (got {g})")

g = v2_case({
    "unified/user.slice/run.scope/memory.max": f"{2 * GiB}\n",
    "unified/user.slice/run.scope/memory.current": f"{1 * GiB}\n",
    "unified/user.slice/run.scope/memory.stat": "anon 1\n",
})
check(g.problem is not None and "inactive" in g.problem, f"a usage with no reclaimable count is said (got {g})")

if os.geteuid() != 0:
    tmp = Path(tempfile.mkdtemp())
    proc = tree(tmp, "0::/run.scope\n", V2,
                {"unified/run.scope/memory.max": f"{2 * GiB}\n",
                 "unified/run.scope/memory.current": f"{1 * GiB}\n",
                 "unified/run.scope/memory.stat": stat(0)})
    os.chmod(tmp / "unified/run.scope/memory.max", 0)
    g = memgroup.group_limit(proc)
    check(g.problem is not None and "memory.max" in g.problem and g.size is None,
          f"an unreadable memory.max is said (got {g})")
else:
    print("  skipped: an unreadable file can't be made as root")

print("the group's folder missing, or a path that climbs out")
g = v2_case({}, cgroup="0::/gone.scope\n")
check(g.problem is not None and g.size is None, f"missing folder is said (got {g})")
g = v2_case({"unified/x/memory.max": f"{2 * GiB}\n"}, cgroup="0::/../x\n")
check(g.problem is not None and g.size is None, f"'..' in the path is refused (got {g})")

print("no cgroup file at all (not Linux /proc)")
tmp = Path(tempfile.mkdtemp())
g = memgroup.group_limit(tmp)
check(g.problem is not None and g.size is None, f"said (got {g})")

print("no cgroup mount where the group can be seen: a limit may be there, unseen")
tmp = Path(tempfile.mkdtemp())
proc = tree(tmp, "0::/run.scope\n", [], {})
g = memgroup.group_limit(proc)
check(g.problem is not None and g.size is None, f"said (got {g})")

# --- memory_available() uses the smaller ---------------------------------------------------
print("memory_available(): RAM and the group's figures, whichever is smaller")
real = memgroup.group_limit
meminfo = Path(tempfile.mkdtemp()) / "meminfo"
meminfo.write_text(f"MemTotal: {125 * GiB // 1024} kB\nMemFree: 1 kB\nMemAvailable: {100 * GiB // 1024} kB\n")
try:
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(8 * GiB, 5 * GiB, None)
    check(clamd.memory_available(meminfo) == (5 * GiB, 8 * GiB), "an 8 GiB limit, 5 GiB left there")
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(200 * GiB, 150 * GiB, None)
    check(clamd.memory_available(meminfo) == (100 * GiB, 125 * GiB), "a limit above RAM changes nothing")
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(None, None, None)
    check(clamd.memory_available(meminfo) == (100 * GiB, 125 * GiB), "no limit: RAM")
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(None, None, "memory.max unreadable")
    check(clamd.memory_available(meminfo) == (100 * GiB, 125 * GiB), "a limit that can't be read: RAM")
finally:
    memgroup.group_limit = real

# --- the YARA allowance (yara_memory_percent) ----------------------------------------------
print("the yara-x memory allowance is a share of what the run may use")
from ensign_scan import yarachild  # noqa: E402

real = memgroup.group_limit
try:
    small = min(ram, 4 * GiB) // 2   # a limit below this machine's RAM, whatever its size
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(small, small // 2, None)
    check(yarachild.allowance(25) == small // 4,
          f"25% of a {small / GiB:.1f} GiB limit (got {yarachild.allowance(25)})")
    memgroup.group_limit = lambda proc=None: memgroup.GroupLimit(None, None, None)
    check(yarachild.allowance(25) == ram * 25 // 100, "no limit: 25% of RAM")
finally:
    memgroup.group_limit = real
if limit is not None and limit < ram:
    check(yarachild.allowance(100) <= limit,
          f"live: 100% is at most the group's {limit / GiB:.1f} GiB (got {yarachild.allowance(100) / GiB:.1f})")

# --- the plan line -------------------------------------------------------------------------
print("the clamscan plan line")
from ensign_scan import scanner  # noqa: E402

text = scanner._memory_budget_text(50, (5 * GiB, 8 * GiB), memgroup.GroupLimit(8 * GiB, 5 * GiB, None))
check("memory limit" in text and "8.0 GiB" in text and "RAM" not in text, f"names the limit: {text!r}")
text = scanner._memory_budget_text(50, (100 * GiB, 125 * GiB), memgroup.GroupLimit(None, None, None))
check("of RAM" in text, f"no limit: of RAM: {text!r}")
note = scanner._memory_limit_note(memgroup.GroupLimit(None, None, "memory.max: unreadable"))
check(note is not None and "memory.max: unreadable" in note and "RAM" in note,
      f"a limit that can't be read is said: {note!r}")
check(scanner._memory_limit_note(memgroup.GroupLimit(8 * GiB, 5 * GiB, None)) is None, "nothing to say otherwise")

print(f"\n{failures} failure(s)")
raise SystemExit(1 if failures else 0)

"""The memory limit on the control group Ensign runs in.

A control group (cgroup) is the kernel's way of limiting a group of
processes: systemd's MemoryMax= sets one on a service or a scope, and a
container runs inside one. Past the limit the kernel reclaims, then kills,
inside the group, however much RAM the machine has free. So when Ensign
plans its memory (how many clamscans at once, how much a sweep or a
handover holds), the group's limit counts as well as the machine's RAM.

Both versions are read: cgroup v2 (one hierarchy, memory.max), and v1's
memory hierarchy (memory.limit_in_bytes), still found beside an empty v2
one in some containers. Every group from Ensign's own up to the top of the
mount counts, since a limit on a parent holds for its children too.

What's left under a limit is the limit less the memory used in that group
that can't be reclaimed: its usage less its inactive file cache (the
kernel's cached file pages it would drop first). That's how much more can
be used there before the kernel has to take memory back.

A limit that can't be read is a problem, said by the caller: never taken
as "no limit", though planning then falls back to the machine's RAM.
"""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path


@dataclasses.dataclass(frozen=True)
class GroupLimit:
    size: int | None     # the lowest limit on the way up, in bytes; None: no limit found
    free: int | None     # what's left under the limits (the lowest), in bytes
    problem: str | None  # why the limits couldn't be read; then size and free are None


_NONE = GroupLimit(None, None, None)

# v2's files at each level, and the line in memory.stat with the cache it
# would reclaim first. memory.high is a limit too: past it the kernel
# throttles the group and reclaims hard, and that pressure is what
# out-of-memory guards (systemd-oomd) act on.
_V2 = (("memory.max", "memory.high"), "memory.current", "inactive_file")
_V1 = (("memory.limit_in_bytes",), "memory.usage_in_bytes", "total_inactive_file")


def _unescape(field: str) -> str:
    """mountinfo writes spaces, tabs, newlines and backslashes as \\ooo."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _mounts(proc: Path) -> list[tuple[str, Path, str, set[str]]]:
    """(root within the hierarchy, mount point, fstype, super options) of
    every cgroup mount, from mountinfo."""
    found = []
    for line in (proc / "mountinfo").read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        fields = line.split()
        if "-" not in fields:
            continue
        dash = fields.index("-")
        if dash < 5 or len(fields) < dash + 4:
            continue
        fstype = fields[dash + 1]
        if fstype not in ("cgroup", "cgroup2"):
            continue
        found.append((_unescape(fields[3]), Path(_unescape(fields[4])), fstype,
                      set(fields[dash + 3].split(","))))
    return found


def _number(folder: Path, name: str) -> int | None:
    """A limit or usage file: a whole number of bytes, or None for "max".
    Raises ValueError (with the file named) if it's anything else."""
    text = (folder / name).read_text(encoding="ascii", errors="replace").strip()
    if text == "max":
        return None
    if not text.isdigit():
        raise ValueError(f"{folder / name}: not a number of bytes ({text[:40]!r})")
    return int(text)


def _inactive(folder: Path, key: str) -> int:
    for line in (folder / "memory.stat").read_text(encoding="ascii", errors="replace").splitlines():
        name, _, value = line.partition(" ")
        if name == key:
            if not value.strip().isdigit():
                raise ValueError(f"{folder / 'memory.stat'}: {key} isn't a number")
            return int(value)
    raise ValueError(f"{folder / 'memory.stat'}: no {key} line")


def _walk(folder: Path, top: Path, files) -> tuple[int | None, int | None]:
    """The lowest limit and the least left under one, from `folder` up to
    `top`."""
    limits, usage, key = files
    size = free = None
    while True:
        for name in limits:
            if not (folder / name).exists():
                continue  # no limit here (v2: no memory controller at this level, or the root)
            limit = _number(folder, name)
            if limit is None:
                continue
            try:
                used = _number(folder, usage)
            except FileNotFoundError:
                raise ValueError(f"{folder}: a limit, but no {usage}") from None
            if used is None:
                raise ValueError(f"{folder / usage}: not a number of bytes")
            try:
                reclaimable = _inactive(folder, key)
            except FileNotFoundError:
                raise ValueError(f"{folder}: a limit, but no memory.stat for its {key}") from None
            left = max(0, limit - max(0, used - reclaimable))
            size = limit if size is None else min(size, limit)
            free = left if free is None else min(free, left)
        if folder == top:
            return size, free
        folder = folder.parent


def group_limit(proc: Path = Path("/proc/self")) -> GroupLimit:
    """The memory limit on this process's control group, and what's left
    under it. GroupLimit(None, None, None) when there's none; `problem` says
    why when it couldn't be read."""
    try:
        lines = (proc / "cgroup").read_text(encoding="utf-8", errors="surrogateescape").splitlines()
        mounts = _mounts(proc)
    except OSError as exc:
        return GroupLimit(None, None, f"{exc.filename or proc}: {exc.strerror}")
    size = free = None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            return GroupLimit(None, None, f"{proc / 'cgroup'}: a line that isn't id:controllers:path")
        _, controllers, path = parts
        if controllers == "":
            kinds = [(m, _V2) for m in mounts if m[2] == "cgroup2"]
        elif "memory" in controllers.split(","):
            kinds = [(m, _V1) for m in mounts if m[2] == "cgroup" and "memory" in m[3]]
        else:
            continue
        if ".." in Path(path).parts:
            return GroupLimit(None, None, f"{proc / 'cgroup'}: a group path with '..' in it ({path[:80]!r})")
        covered = False
        for (root, point, _, _), files in kinds:
            rel = Path(path).relative_to(root) if Path(path).is_relative_to(root) else None
            if rel is None:
                continue  # this mount shows another part of the hierarchy
            covered = True
            folder = point / rel
            if not folder.is_dir():
                return GroupLimit(None, None, f"its group's folder {folder} isn't there")
            try:
                s, f = _walk(folder, point, files)
            except (OSError, ValueError) as exc:
                why = f"{exc.filename}: {exc.strerror}" if isinstance(exc, OSError) else str(exc)
                return GroupLimit(None, None, why)
            if s is not None:
                size = s if size is None else min(size, s)
                free = f if free is None else min(free, f)
        if not covered:
            # A limit may be set on this group (from outside a container,
            # say) with no way to see it here.
            which = "cgroup v2" if controllers == "" else "cgroup v1 memory"
            return GroupLimit(None, None, f"no {which} filesystem mounted where its group ({path[:80]!r}) "
                                          f"can be seen")
    return GroupLimit(size, free, None) if size is not None else _NONE

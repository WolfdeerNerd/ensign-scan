"""ClamAV: a minimal clamd Unix-socket client, and the clamscan runner.

Every verdict comes from clamscan (scan_fds_with_clamscan), run with
ClamAV's limits lifted, three raised (CLAMSCAN_LIMITS): past most of them
ClamAV skips part of a file and still says "OK", and only clamscan's
command line can lift them. clamscan is found only in the system's own
folders (find_clamscan), with a signature folder only root and system
accounts can change (database_problem). Files reach it as in-memory copies
(memory_copy; Scanner.run_clamscan), never by a path it would open again.

clamd is asked only for its signature version, its config (the signature
folder clamscan uses) and its memory use. Its scan commands (SCAN, FILDES:
Ensign passes an already-open descriptor, as `clamdscan --fdpass` does) are
still here, for the tests' stand-ins and diagnostics, but no verdict is
taken from them. A clamd running as root, or as the user running Ensign,
is refused (scanner.py).
"""
from __future__ import annotations

import dataclasses
import logging
import os
import re
import signal
import shutil
import socket
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import longrun
from . import memgroup
from .models import ScanStatus

log = logging.getLogger(__name__)

# clamd labels a FILDES reply with its own descriptor number ("fd[10]: OK"),
# not a path. Swapped for the real path so stored results and reports read
# the same whichever way a file was scanned.
_FD_LABEL_RE = re.compile(r"^fd\[\d+\]: ")

# clamscan's and clamd's name for "this file went past a scan limit, so it
# was not (fully) scanned" when AlertExceedsMax / --alert-exceeds-max is on:
# Heuristics.Limits.Exceeded.MaxFileSize, .MaxScanSize, .MaxRecursion, ...
# Reported as FOUND, but it is not an infection.
LIMITS_EXCEEDED_PREFIX = "Heuristics.Limits.Exceeded"

# clamscan's name for "this archive or document is encrypted, so it couldn't
# look inside" with --alert-encrypted: Heuristics.Encrypted.Zip, .RAR,
# .7Zip, .PDF, .OLE2 (an encrypted Office file), ... Reported as FOUND, but
# it is not an infection. Without the option, clamscan says "OK".
ENCRYPTED_PREFIX = "Heuristics.Encrypted"

# clamd's wording for "file too large to scan" is inconsistent across
# versions -- some report it plainly, others substitute the misleading
# "Can't allocate memory" for the exact same underlying condition
# (a known, longstanding clamd quirk, not an actual OOM).
_SIZE_LIMIT_MARKERS = ("size limit exceeded", "size limit reached", "can't allocate memory")


def is_size_limit_error(raw: str) -> bool:
    """True if a clamd response indicates a size-limit rejection, not a
    genuine scan failure -- these call for a different remedy (raise the
    limit, or fall back to the clamscan CLI) than a real error does."""
    text = raw.lower()
    return any(marker in text for marker in _SIZE_LIMIT_MARKERS)


_PERMISSION_MARKERS = ("access denied", "permission denied")


def is_permission_error(raw: str) -> bool:
    """True if a clamd response indicates it couldn't read the file due
    to permissions -- as opposed to a size limit or a genuine scan
    failure. Used to distinguish "clamd was refused" from "clamd tried
    and something went wrong."""
    text = raw.lower()
    return any(marker in text for marker in _PERMISSION_MARKERS)


# clamscan is looked for in the system's own folders, never your PATH
# (trust.system_command): every verdict comes from it, so a "clamscan"
# earlier in your PATH could answer "OK" for every file.
# The signature folder clamscan uses when clamd's config names none.
DEFAULT_DATABASE_DIR = "/var/lib/clamav"


def find_clamscan() -> tuple[str | None, str | None]:
    """(clamscan's absolute path, None), or (None, why it can't be used):
    not in the system's folders, or someone besides root could change it
    (trust.untrusted_reason: the file and every folder above it)."""
    from . import trust
    found, why = trust.system_command("clamscan")
    if found is None and shutil.which("clamscan", path=trust.SYSTEM_PATH) is None:
        return None, "the 'clamscan' command isn't installed (it comes with ClamAV)"
    return found, why


def system_uid_min() -> int:
    """The first uid for a person's account (UID_MIN in /etc/login.defs,
    1000 by default). Below it: root and the system's own accounts."""
    try:
        with open("/etc/login.defs", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "UID_MIN" and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return 1000


def database_problem(folder: str) -> str | None:
    """Why clamscan shouldn't load signatures from `folder`, or None.

    An empty or edited database makes every file "OK", so the folder must
    be one only root and the system's own accounts can change -- ClamAV's
    (clamav; on Fedora, clamupdate), never a person's: the folder, every
    folder above it and every file in it owned by root or a system account
    (below UID_MIN) other than the one running Ensign (or, under sudo, the
    one who ran it), writable by no group or other user, and no symlinks
    among its files. That is how freshclam keeps it."""
    import stat as stat_mod
    uid_min = system_uid_min()
    yours = {os.getuid(), os.geteuid()}
    if os.environ.get("SUDO_UID", "").isdigit():
        yours.add(int(os.environ["SUDO_UID"]))
    yours.discard(0)
    real = os.path.realpath(folder)

    def bad(name: str, st: os.stat_result) -> str | None:
        if st.st_uid in yours or not (st.st_uid == 0 or st.st_uid < uid_min):
            return f"{name} is owned by uid {st.st_uid}, a person's account, not root or ClamAV's own"
        if st.st_mode & (stat_mod.S_IWGRP | stat_mod.S_IWOTH):
            return f"{name} can be changed by its group or by anyone"
        return None

    # The folder and every folder above it (realpath: no symlinks left).
    current = real
    while True:
        try:
            st = os.lstat(current)
        except OSError as exc:
            return f"couldn't check {current}: {exc.strerror or exc}"
        if not stat_mod.S_ISDIR(st.st_mode):
            return f"{current} isn't a folder"
        why = bad(current, st)
        if why:
            return why
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    try:
        names = os.listdir(real)
    except OSError as exc:
        return f"couldn't list {real}: {exc.strerror or exc}"
    for name in names:
        path = os.path.join(real, name)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue   # freshclam replacing a file just now
        except OSError as exc:
            return f"couldn't check {path}: {exc.strerror or exc}"
        if stat_mod.S_ISLNK(st.st_mode):
            return f"{path} is a symlink"
        if stat_mod.S_ISDIR(st.st_mode):
            continue   # clamscan doesn't load signatures from folders inside it
        why = bad(path, st)
        if why:
            return why
    return None


def _clamscan_env() -> dict[str, str]:
    """clamscan's environment (trust.clean_env)."""
    from .trust import clean_env
    return clean_env()


# --- clamd's config -----------------------------------------------------------
#
# Read for its DatabaseDirectory (the signatures clamscan loads). Its size
# limits no longer decide anything: clamd's verdicts aren't used, since past
# them (and most of its other limits) clamd still answers "OK".
#
# ClamAV itself can't scan a file past about 2 GiB, whatever the settings:
# its code still uses 32-bit sizes in places (ClamAV's developers, on the
# clamav-users list, 2023). Measured on ClamAV 1.5.4: 2,147,483,645 bytes is
# the largest file scanned, one byte more is refused. Such files can't be
# checked by any ClamAV tool; clamscan reports them as
# Heuristics.Limits.Exceeded.MaxFileSize, and Ensign records them as
# "incomplete" -- never as clean.

# ClamAV's defaults since 1.0 (older releases used 25M and 100M). Used when
# clamd's config can't be found or read, and for any setting it leaves out.
DEFAULT_MAX_FILE_SIZE = 100 * 2**20
DEFAULT_MAX_SCAN_SIZE = 400 * 2**20
# Signatures that use regular expressions (PCRE) are skipped for files
# larger than PCREMaxFileSize -- the rest of the file is still scanned, and
# clamd still says "OK". So it counts as one of clamd's limits too.
DEFAULT_PCRE_MAX_FILE_SIZE = 100 * 2**20
# The largest value ClamAV documents for MaxFileSize ("up to 2000MB").
# Anything bigger always goes to clamscan, which gives the real answer --
# so if a future ClamAV raises its ceiling, those files simply get scanned.
CLAMAV_MAX_SETTING = 2000 * 2**20
# The deepest ClamAV will unpack archives inside archives: clamscan refuses
# --max-recursion above 100 (measured on ClamAV 1.5.4; its default is 17).
CLAMAV_MAX_RECURSION = 100
# The largest count clamscan takes for its count limits: it reads them with
# C's atoi, so anything past a signed 32-bit int doesn't parse.
CLAMAV_MAX_COUNT = 2**31 - 1
# Three limits are raised, not lifted, since lifting them costs time, memory
# or a crash on a crafted file (measured on ClamAV 1.5.4):
# - Regular-expression steps (default 100,000): a file built to make one
#   expression backtrack takes 2.4 s at 100 million steps, 22.5 s at a
#   billion, per expression and match attempt.
# - Regular-expression depth (default 2,000): 265 MB at a million, and at
#   ten million ClamAV runs out of memory (745 MB) and gives an error.
# - Nesting in Hangul word-processor (HWP3) files (default 16): parsed by
#   recursion in C, so too deep crashes clamscan. Untested: no crafted file.
# Past them ClamAV quietly skips that part and still says "OK"; with
# --clamscan-debug Ensign reads clamscan's debug log and reports the file
# as not fully scanned (cut_short_reasons).
CLAMAV_PCRE_MATCH_LIMIT = 100_000_000
CLAMAV_PCRE_DEPTH_LIMIT = 1_000_000
CLAMAV_HWP3_DEPTH = 256

# Every limit ClamAV has, lifted or raised (the three above), for every
# clamscan run. Most of them don't say anything when they're hit, even with
# --alert-exceeds-max: ClamAV skips that step and still answers "OK"
# (checked in ClamAV 1.5.4's source, and by test: a planted signature was
# missed past each of the HTML, script, regular-expression and partition
# limits). Values matter:
# - Size limits: 0 means "no limit". clamscan turns a size of 0 into the
#   largest number it can hold (MaxFileSize then stops at ClamAV's 2 GiB
#   ceiling, which it does report).
# - Count limits: 0 means "none at all" (0 partitions, 0 icons scanned), so
#   they get CLAMAV_MAX_COUNT instead. --max-files is the exception: 0 is
#   "no limit" there. --max-recursion can't be 0 or above 100; past 100 it
#   is reported (Heuristics.Limits.Exceeded.MaxRecursion).
CLAMSCAN_LIMITS = (
    "--max-filesize=0", "--max-scansize=0", "--max-files=0",
    f"--max-recursion={CLAMAV_MAX_RECURSION}",
    "--max-embeddedpe=0", "--max-htmlnormalize=0", "--max-htmlnotags=0",
    "--max-scriptnormalize=0", "--max-ziptypercg=0", "--pcre-max-filesize=0",
    f"--max-partitions={CLAMAV_MAX_COUNT}", f"--max-iconspe={CLAMAV_MAX_COUNT}",
    f"--max-rechwp3={CLAMAV_HWP3_DEPTH}", f"--pcre-match-limit={CLAMAV_PCRE_MATCH_LIMIT}",
    f"--pcre-recmatch-limit={CLAMAV_PCRE_DEPTH_LIMIT}",
)

# What ClamAV writes to its debug log (clamscan --debug) when it stops
# short on part of a file and goes on to say "OK" anyway: its own wording
# (libclamav, 1.5.4 and 1.5.5), and what Ensign tells you. The log isn't
# trustworthy text -- names from inside archives go into it as they are,
# newlines included -- so a line can be forged; Ensign only ever uses one
# to mark the file it came from as not fully scanned (scan_fds_with_clamscan).
_DEBUG_PREFIX = "LibClamAV debug: "
_CUT_SHORT_MARKERS = (
    ("cli_pcre_match: pcre_exec: match limit exceeded",
     "a regular-expression signature ran out of steps (PCREMatchLimit)"),
    ("cli_pcre_match: pcre_exec: recursive limit exceeded",
     "a regular-expression signature ran out of depth (PCRERecMatchLimit)"),
    ("pcre max filesize", "regular-expression signatures were skipped (PCREMaxFileSize)"),
    ("cli_scanhtml: exiting (file larger than MaxHTMLNormalize)", "HTML wasn't normalised (MaxHTMLNormalize)"),
    ("cli_scanhtml: skipping notags", "HTML's text-only pass was skipped (MaxHTMLNoTags)"),
    ("cli_scanscript: exiting", "a script wasn't normalised (MaxScriptNormalize)"),
    ("scanraw: MaxEmbeddedPE exceeded", "no search for programs hidden inside (MaxEmbeddedPE)"),
    ("Not checking for embedded PEs (zip file > MaxZipTypeRcg)",
     "a zip wasn't searched for programs hidden inside (MaxZipTypeRcg)"),
    # An archive it couldn't unpack (a part of a split set, damaged, ...):
    # a whole archive logs none of these (checked on RAR 5, solid, nested,
    # self-extracting and 7z archives, ClamAV 1.5.4).
    ("RAR: Error extracting file", "a file inside a RAR archive couldn't be unpacked"),
    ("RAR: File not found, Extraction failed", "a file inside a RAR archive couldn't be unpacked"),
    ("RAR: Error (", "part of a RAR archive's file list couldn't be read"),
    ("cli_7unz: error", "a 7z archive couldn't be unpacked"),
    ("maximum partitions reached", "only some of a disk image's partitions were scanned (MaxPartitions)"),
    ("max partitions reached", "only some of a disk image's partitions were scanned (MaxPartitions)"),
    ("halting after file scan because: The scanned object was verified and deemed trusted",
     "ClamAV trusted a program by its code signature and didn't scan it further"),
)
# "Descriptor[N]: Continuing after file scan resulted with: <ClamAV's
# message>": ClamAV hit something in part of the file (a limit, data it
# couldn't parse, unpack or read) and carried on. Any message but these two.
_CONTINUING = "Continuing after file scan resulted with: "
_CONTINUING_FINE = ("No viruses detected", "Virus(es) detected")
# In the result of a file the debug log shows ClamAV stopped short on.
CUT_SHORT_MARK = "ClamAV didn't scan all of it"

# A limits or encrypted alert in clamscan's lines, as Ensign stores them (scan_result).
_LIMITS_FOUND_RE = re.compile(rf"\b({re.escape(LIMITS_EXCEEDED_PREFIX)}\.\w+) FOUND")
_ENCRYPTED_FOUND_RE = re.compile(rf"\b({re.escape(ENCRYPTED_PREFIX)}\.\w+) FOUND")


def is_note(signature: str) -> bool:
    """Whether a name clamscan reports as FOUND is ClamAV saying it didn't
    scan all of a file (a limit, or something encrypted), not a signature
    that matched."""
    return signature.startswith((LIMITS_EXCEEDED_PREFIX, ENCRYPTED_PREFIX))


def partly_scanned(raw: str) -> str | None:
    """Why a clamscan result (scan_result, as Ensign stored it) shows ClamAV
    didn't scan all of the file, whatever else it found; None if it
    doesn't. A match next to it doesn't make the rest of the file checked:
    a file whose every match you allowed is still not fully scanned."""
    if not raw.startswith("clamscan: "):
        return None
    why = [f"encrypted: ClamAV couldn't look inside it ({name})"
           for name in dict.fromkeys(_ENCRYPTED_FOUND_RE.findall(raw))]
    why += [f"ClamAV stopped at one of its limits ({name})"
            for name in dict.fromkeys(_LIMITS_FOUND_RE.findall(raw))]
    at = raw.find(CUT_SHORT_MARK)
    if at >= 0:
        why.append(raw[at:].rstrip(")").replace(" (", ": ", 1))
    return "; ".join(why) or None


def cut_short_reasons(line: str) -> str | None:
    """What a line of clamscan's debug log says ClamAV skipped, or None."""
    if not line.startswith(_DEBUG_PREFIX):
        return None
    text = line[len(_DEBUG_PREFIX):].rstrip("\n")
    for marker, said in _CUT_SHORT_MARKERS:
        if marker in text:
            return said
    at = text.find(_CONTINUING)
    if at >= 0:
        message = text[at + len(_CONTINUING):].strip()
        if message and message not in _CONTINUING_FINE:
            return f"ClamAV carried on past part of it: {message[:80]}"
    return None

# Where distributions put clamd's config, for when clamd's command line
# doesn't say (Arch, Debian/Ubuntu: clamd.conf; Fedora: clamd.d/scan.conf).
_CONFIG_CANDIDATES = ("/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf")
_SIZE_RE = re.compile(r"^(\d+)([kKmMgG]?)$")
_SIZE_UNITS = {"": 1, "k": 2**10, "m": 2**20, "g": 2**30}
_CLAMSCAN_LINE_RE = re.compile(r"^/proc/self/fd/(\d+): (.*)$")

_YES = ("yes", "true", "1")


@dataclass(frozen=True)
class ClamdLimits:
    max_file_size: int           # bytes; 0 = no limit set (ClamAV's own ceiling still applies)
    max_scan_size: int           # bytes; 0 = no limit set
    database_dir: str | None     # clamd's DatabaseDirectory, so clamscan uses the same signatures
    alert_exceeds_max: bool
    source: str                  # the config file read, or why the defaults are in use
    pcre_max_file_size: int = DEFAULT_PCRE_MAX_FILE_SIZE  # bytes; 0 = no limit

    @property
    def scan_limit(self) -> int:
        """The smallest of clamd's size limits. Nothing in a scan uses it:
        every file goes to clamscan, with the limits switched off."""
        limits = [n for n in (self.max_file_size, self.max_scan_size, self.pcre_max_file_size)
                  if n > 0]
        return min(limits + [CLAMAV_MAX_SETTING])


def _parse_size(text: str) -> int | None:
    match = _SIZE_RE.match(text.strip().strip('"'))
    if not match:
        return None
    return int(match.group(1)) * _SIZE_UNITS[match.group(2).lower()]


def parse_clamd_config(text: str, source: str) -> ClamdLimits:
    """The settings Ensign needs from clamd.conf text. Lines are
    "Option value"; "#" starts a comment; the last occurrence wins."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, value = line.partition(" ")
        values[key.lower()] = value.strip()

    def size(key: str, default: int) -> int:
        parsed = _parse_size(values.get(key.lower(), ""))
        return default if parsed is None else parsed

    return ClamdLimits(
        max_file_size=size("MaxFileSize", DEFAULT_MAX_FILE_SIZE),
        max_scan_size=size("MaxScanSize", DEFAULT_MAX_SCAN_SIZE),
        database_dir=values.get("databasedirectory", "").strip('"') or None,
        alert_exceeds_max=values.get("alertexceedsmax", "").lower() in _YES,
        source=source,
        pcre_max_file_size=size("PCREMaxFileSize", DEFAULT_PCRE_MAX_FILE_SIZE),
    )


DEFAULT_LIMITS = ClamdLimits(DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_SCAN_SIZE, None, False, "ClamAV defaults")


def _config_from_cmdline(pid: int) -> str | None:
    """The -c/--config-file path from a clamd process's command line."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            args = [os.fsdecode(a) for a in f.read().split(b"\0") if a]
    except OSError:
        return None
    for i, arg in enumerate(args):
        if arg in ("-c", "--config-file") and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith("--config-file="):
            return arg.split("=", 1)[1]
    return None


def read_clamd_limits(pids: list[int] | None = None) -> ClamdLimits:
    """clamd's config (its signature folder and limits), from the config the
    running clamd was started with (its command line), else the
    distribution's usual path, else ClamAV's defaults. Never raises: a config
    it can't read gives the defaults, and `source` says so (the scan then
    says which signature folder clamscan uses)."""
    paths = [p for p in (_config_from_cmdline(pid) for pid in (pids or [])) if p]
    paths += [p for p in _CONFIG_CANDIDATES if p not in paths]
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return parse_clamd_config(f.read(), path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return ClamdLimits(DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_SCAN_SIZE, None, False,
                               f"ClamAV defaults ({path}: {exc.strerror})")
    return ClamdLimits(DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_SCAN_SIZE, None, False,
                       "ClamAV defaults (no clamd config found)")


# --- memory, for deciding how many clamscans can run at once ----------------

def memory_available(meminfo: str | Path = "/proc/meminfo") -> tuple[int, int] | None:
    """(available, total) in bytes: MemAvailable and MemTotal from
    /proc/meminfo, or the limit on Ensign's control group and what's left
    under it, whichever is smaller (memgroup.py). MemAvailable is the
    kernel's own estimate of what can be used without swapping. None if
    meminfo can't be read. A group limit that can't be read leaves RAM's
    figures; the run's plan says so (scanner._memory_limit_note)."""
    values = {}
    try:
        with open(meminfo, encoding="ascii", errors="replace") as f:
            for line in f:
                key, _, rest = line.partition(":")
                if key in ("MemAvailable", "MemTotal"):
                    values[key] = int(rest.split()[0]) * 1024  # reported in kB
    except (OSError, ValueError, IndexError):
        return None
    if len(values) < 2:
        return None
    available, total = values["MemAvailable"], values["MemTotal"]
    group = memgroup.group_limit()
    if group.size is not None:
        available, total = min(available, group.free), min(total, group.size)
    return available, total


def process_memory(pid: int) -> int | None:
    """A process's resident memory (VmRSS) in bytes, or None."""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


# --- clamscan: every verdict ---------------------------------------------------

def clamscan_temp_dir() -> str:
    """Where clamscan unpacks archives. clamscan's own default is /tmp, which
    on many systems (Arch among them) is held in RAM: several clamscans
    unpacking large archives there would use memory outside Ensign's budget.
    /var/tmp is on disk and writable by everyone. Not clamd's
    TemporaryDirectory: that is often writable only by the clamav user,
    and clamscan runs as you unless Ensign runs as root."""
    return "/var/tmp" if os.path.isdir("/var/tmp") else "/tmp"


# Every clamscan Ensign starts runs in the sandbox (sandbox.py). Off only in
# tests that stand in for clamscan with a shell script, which the sandbox's
# list of system calls (clamscan's own) isn't meant for.
SANDBOX = True
# --allow-no-landlock: on a kernel without Landlock, run clamscan with the
# rest of its sandbox rather than not at all. Where Landlock exists, it's
# applied either way.
LANDLOCK_OPTIONAL = False


def private_temp_dir(run_as: tuple[int, int] | None) -> str:
    """A new folder for one clamscan call's temporary files, inside
    clamscan_temp_dir(), that only clamscan's user can use (mode 700). The
    sandbox lets clamscan write here and nowhere else. Removed afterwards."""
    folder = tempfile.mkdtemp(prefix="ensign-clamscan-", dir=clamscan_temp_dir())
    if run_as is not None:
        os.chown(folder, run_as[0], run_as[1])
    return folder


def _option(base: list[str], name: str) -> str | None:
    """The value of --name=VALUE in clamscan's command line."""
    for arg in base:
        if arg.startswith(f"--{name}="):
            return arg.split("=", 1)[1]
    return None


def _command(base: list[str], args: list[str], run_as: tuple[int, int] | None,
             fds=()) -> tuple[list[str], dict]:
    """clamscan's command line and subprocess options, in the sandbox: it
    reads only the system's folders, its signatures and the files it's
    handed, writes only its temporary folder, and runs nothing else. The
    sandbox switches to `run_as` itself, after building its rules as the
    user Ensign runs as. Without the sandbox (tests only), subprocess does."""
    argv = base + args
    if not SANDBOX:
        kwargs = {"user": run_as[0], "group": run_as[1], "extra_groups": []} if run_as else {}
        return argv, kwargs
    from . import sandbox
    on_disk = []   # files clamscan opens again by path: allowed by their open descriptor
    for fd in fds:
        try:
            if not os.readlink(f"/proc/self/fd/{fd}").startswith("/memfd:"):
                on_disk.append(fd)
        except OSError:
            on_disk.append(fd)
    database, tempdir = _option(base, "database"), _option(base, "tempdir")
    return sandbox.command(argv, reads=[database] if database else [], read_fds=on_disk,
                           writes=[tempdir] if tempdir else [], user=run_as,
                           landlock_optional=LANDLOCK_OPTIONAL), {}


def clamscan_user() -> tuple[int, int] | None:
    """(uid, gid) to run clamscan as. As root, the 'clamav' user, for the
    same reason Ensign refuses a root clamd: clamscan parses untrusted
    files. Otherwise None (run as yourself; nothing to drop). Raises
    LookupError if Ensign runs as root and there is no 'clamav' user."""
    if os.geteuid() != 0:
        return None
    import pwd
    try:
        entry = pwd.getpwnam("clamav")
    except KeyError:
        raise LookupError("no 'clamav' user to run clamscan as") from None
    return entry.pw_uid, entry.pw_gid


def _clamscan_verdict(said: list[str], stderr: str) -> "ScanOutcome":
    """One file's outcome from clamscan's line(s) for it."""
    raw = "clamscan: " + (" / ".join(said) if said else "no result")
    found = [s[: -len(" FOUND")].strip() for s in said if s.endswith(" FOUND")]
    threats = list(dict.fromkeys(t for t in found if not is_note(t)))
    if threats:   # with --allmatch, every signature that matched, one line each
        return ScanOutcome(ScanStatus.INFECTED, raw, threats[0],
                           also=tuple((t, "clamav") for t in threats[1:]))
    if found:  # only a limits or encrypted alert: ClamAV didn't (fully) scan it
        return ScanOutcome(ScanStatus.INCOMPLETE, raw, found[0])
    if said and all(s == "OK" for s in said):   # any other line first: not a clean answer
        return ScanOutcome(ScanStatus.CLEAN, raw)
    errors = stderr.strip().splitlines()
    detail = said[-1] if said else (errors[-1] if errors else "no output")
    return ScanOutcome(ScanStatus.ERROR, f"clamscan: {detail}")


def _stderr_tail(err, logs) -> str:
    """The last lines of clamscan's stderr (its errors; only the last is
    used), read in pieces: however much it wrote, even one endless line,
    memory stays small. With logs=(list, fds), a --clamscan-debug run: what
    its debug log says ClamAV skipped is collected too, and the debug lines
    themselves aren't kept in the tail."""
    said: set[str] = set()
    tail: list[str] = []
    while piece := err.readline(1 << 16):   # a line, or 64 KiB of one
        line = piece.decode("utf-8", "replace")
        if logs is not None:
            reason = cut_short_reasons(line)
            if reason:
                said.add(reason)
            if line.startswith(_DEBUG_PREFIX):
                continue
        tail = (tail + [line])[-20:]
    if logs is not None:
        out, fds = logs
        out.append((list(fds), said))
    return "".join(tail)


def scan_fds_with_clamscan(
    fds: list[int], limits: ClamdLimits, run_as: tuple[int, int] | None = None,
    on_result=None, max_scantime_ms: int | None = None, label: str | None = None,
    debug: bool = False,
) -> dict[int, "ScanOutcome"]:
    """Scan already-open files with one clamscan run, limits switched off.

    The descriptors are inherited by clamscan and named to it as
    /proc/self/fd/N, so clamscan's output names each file by its fd number,
    never by a filename someone chose. clamscan doesn't read the descriptor
    itself, though: it resolves the link to the file's current path, checks
    it with access() and opens it again. So clamscan needs read permission
    on the file. (The path it resolves is always where that very file is
    now, so a renamed file is still the same file and a deleted one fails;
    only a swap in the microseconds between its lookup and its open could
    slip another file in.)

    Under sudo, clamscan runs as the clamav user (`run_as`), which can't
    read your private files (mode 600, say), and access() ignores any
    capability that could allow it. Those files come back "Access denied",
    and are handed over through memory instead (_scan_denied): copied by
    the kernel into in-memory files (memfd) only clamav can read, never
    written to disk, and scanned together in one more run. A file too large
    to hold in memory right now is fed to clamscan on stdin instead, still
    as clamav: clamscan copies stdin to a temporary file in its tempdir
    first, created readable by clamav only (umask 077) and deleted after
    the scan.

    One run for many files, because each run loads the whole signature
    database (seconds, and up to a GB or two of memory, on top of clamd's
    copy). `run_as` drops clamscan to that (uid, gid) -- see clamscan_user().

    clamscan reports each file as soon as it is done with it, so results are
    read as they come: `on_result(fd, outcome)`, if given, is called for each
    file the moment its result is known, not when the whole run ends. "OK"
    is the last word on a file, so it is passed on at once; a detection
    (with --allmatch there can be several), a limits alert or an error may
    be followed by another line about the same file, so those wait until
    clamscan moves on (all of a file's lines come together). Every fd gets
    exactly one call -- files clamscan never reported (it died) get an
    error.

    The size limits are off, but ClamAV has a time limit too: it stops
    scanning any one file after MaxScanTime (two minutes unless changed) and
    reports Heuristics.Limits.Exceeded.MaxScanTime, which comes back here as
    "not fully scanned". That default is left alone unless `max_scantime_ms`
    is given: milliseconds allowed per file, or 0 for no per-file limit.

    The run itself has no time limit: however long it takes, it gets its
    answer. A long one is logged (longrun.Watch) as `label`, so a run that
    seems stuck can be told from one that is slow.

    Every other limit is lifted too (CLAMSCAN_LIMITS): most of ClamAV's
    limits skip part of the scan and still say "OK", so none is left at
    ClamAV's value. Past what can't be lifted, ClamAV either reports the
    file as not fully scanned (nesting deeper than CLAMAV_MAX_RECURSION,
    more than 2 GiB) or, for a regular expression made to backtrack past
    its step limit, quietly doesn't match: a limit Ensign states, since
    nothing can catch it.

    If clamscan dies part-way through (a crafted file can crash it), the
    file it was on is the first one it hadn't reported: clamscan works
    through its files in order and reports each when done. That one is
    recorded as an error, and the rest are scanned again in a new run, so
    one bad file can't take a whole batch's results with it.

    --allmatch: every signature that matches a file is reported, not only
    the first, so a false positive you allowed can't hide a second,
    different detection in the same content.

    `debug` (--clamscan-debug): clamscan also writes its debug log, and a
    file ClamAV stopped short on while still saying "OK" -- past one of the
    raised limits, or on data it couldn't parse, unpack or read
    (cut_short_reasons) -- comes back as not fully scanned instead.
    clamscan with --debug has been seen missing a second signature that a
    run without it finds (ClamAV 1.5.4 and 1.5.5, with --allmatch, in a
    large HTML page). So the verdicts come from a run without --debug, and
    the debug run only adds to them (_with_debug_run). The log
    doesn't say which file a line is about, and names from inside archives
    go into it as they are, so a line could be forged. So when a run's log
    has such a line, its files are scanned again in halves, and halves of
    those, until each line is pinned to one file scanned on its own (_pin):
    a forged line can only mark the file that holds it. Results are then
    passed on once each file's is final, not as clamscan reports them.

    Returns an outcome per fd; "raw" is clamscan's line(s) for that file.
    """
    if max_scantime_ms is not None and max_scantime_ms < 0:
        raise ValueError("max_scantime_ms must be 0 (no limit) or a positive number of milliseconds")
    command, why = find_clamscan()
    if command is None:
        fail = ScanOutcome(ScanStatus.ERROR, f"clamscan: {why}")
        for fd in fds:
            if on_result is not None:
                on_result(fd, fail)
        return dict.fromkeys(fds, fail)
    try:
        tempdir = private_temp_dir(run_as)
    except OSError as exc:
        fail = ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't make its temporary folder ({exc.strerror})")
        for fd in fds:
            if on_result is not None:
                on_result(fd, fail)
        return dict.fromkeys(fds, fail)
    try:
        return _scan_fds_in(fds, limits, run_as, on_result, max_scantime_ms, label, debug, command, tempdir)
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)


def _scan_fds_in(fds, limits, run_as, on_result, max_scantime_ms, label, debug, command, tempdir):
    """scan_fds_with_clamscan, with clamscan's own temporary folder made."""
    base = [command, "--no-summary", "--stdout", *CLAMSCAN_LIMITS,
            "--allmatch", "--alert-exceeds-max", "--alert-encrypted", f"--tempdir={tempdir}"]
    if debug:
        base.append("--debug")
    if max_scantime_ms is not None:
        base.append(f"--max-scantime={int(max_scantime_ms)}")
    # The real path: what database_problem() checked, with no symlink
    # along the way left to re-point.
    base.append(f"--database={os.path.realpath(limits.database_dir or DEFAULT_DATABASE_DIR)}")

    what = label or f"clamscan of {len(fds)} file{'' if len(fds) == 1 else 's'}"
    normal = _one_pass(fds, base, run_as, what)
    outcomes: dict[int, ScanOutcome] = {}

    def final(fd: int, raw: ScanOutcome) -> None:
        # Both answers are in: passed on now, as the raw pass reports it
        # (each file once), not when the whole run ends.
        outcomes[fd] = with_raw_pass(normal.get(fd) or _no_result(), raw)
        if on_result is not None:
            on_result(fd, outcomes[fd])

    _one_pass(fds, [*base, RAW_PASS], run_as, f"{what}, its raw bytes ({RAW_PASS})", final)
    for fd in fds:
        if fd not in outcomes:   # never happens: every fd gets an answer; never left out if it did
            final(fd, _no_result())
    return outcomes


def _one_pass(fds: list[int], base: list[str], run_as: tuple[int, int] | None,
              what: str, on_final=None) -> dict[int, "ScanOutcome"]:
    """One clamscan pass over `fds` with `base`: an outcome for each, files
    the clamav user couldn't open handed over another way (_scan_denied).
    `on_final(fd, outcome)`, if given, is called once per file, as soon as
    its answer in this pass is final."""
    outcomes: dict[int, ScanOutcome] = {}
    denied: list[int] = []   # clamav couldn't read these: handed over another way

    def settle(fd: int, outcome: ScanOutcome) -> None:
        outcomes[fd] = outcome
        if (run_as is not None and outcome.status is ScanStatus.ERROR
                and outcome.raw.endswith(_ACCESS_DENIED)):
            denied.append(fd)
            return  # final once the other way has the real answer
        if on_final is not None:
            on_final(fd, outcome)

    _run_checked(base, list(fds), run_as, what, settle, outcomes)
    if denied:
        _scan_denied(denied, base, run_as, what, outcomes, on_final)
    return outcomes


# clamscan's second pass over every file. ClamAV doesn't scan the raw bytes
# of a file it types as HTML (libclamav/scanners.c: "raw HTML files are not
# scanned, unless safety measure activated via DCONF"): only its normalised
# text, lowercased, with whitespace and tags changed. An HTML tag in a
# file's first kilobyte or so is enough, in a script, a text file or a file
# inside an archive, and then no "any file" signature with an uppercase
# letter can match it. With this option ClamAV scans the raw bytes instead
# (and doesn't normalise), so the two passes together see both. Which files
# ClamAV types as HTML can't be told from outside it (archives, and its list
# of HTML markers comes with the daily database), so every file gets both.
RAW_PASS = "--scan-html=no"


def with_raw_pass(normal: "ScanOutcome", raw: "ScanOutcome") -> "ScanOutcome":
    """A file's result from both passes: `normal` as ClamAV scans by
    default, `raw` with RAW_PASS. A signature from either counts, every one
    listed. A file neither flags is clean only if both said so: otherwise
    the pass that didn't say "OK" stands (an error, or not fully scanned),
    and says which pass it was. Beside a hit, the other pass's error or
    limit is kept, as it is for the debug run (_with_debug_run)."""
    found = list(dict.fromkeys(sig for o in (normal, raw) if o.status is ScanStatus.INFECTED
                               for sig in o.signatures))
    if found:
        # By which pass, not by identity: the two answers can be one object.
        by_normal = normal.status is ScanStatus.INFECTED
        first, other = (normal, raw) if by_normal else (raw, normal)
        text = first.raw
        if not by_normal:
            text += f" (found by the pass over its raw bytes, {RAW_PASS})"
        extra = [name for name, _engine in found if name not in {n for n, _e in first.signatures}]
        if extra:
            text += f" (and by the pass over its raw bytes, {RAW_PASS}: {', '.join(extra)} FOUND)"
        if other.status in (ScanStatus.ERROR, ScanStatus.INCOMPLETE):
            which = f"the pass over its raw bytes ({RAW_PASS})" if by_normal else "the normal pass"
            text += f" ({which}: {other.raw})"
        return ScanOutcome(ScanStatus.INFECTED, text, found[0][0], found[0][1], tuple(found[1:]))
    if normal.status is ScanStatus.CLEAN and raw.status is not ScanStatus.CLEAN:
        return dataclasses.replace(raw, raw=f"{raw.raw} (in the pass over its raw bytes, {RAW_PASS})")
    return normal


def _run_checked(base: list[str], fds: list[int], run_as: tuple[int, int] | None, what: str,
                 settle, outcomes: dict[int, "ScanOutcome"]) -> None:
    """_run_until_done, and with --debug in `base`, the debug log's check:
    each file's result is settled once it's final (see scan_fds_with_clamscan)."""
    if "--debug" not in base:
        _run_until_done(base, fds, run_as, what, settle, outcomes)
        return
    verdicts: dict[int, ScanOutcome] = {}
    _run_until_done(_without_debug(base), fds, run_as, what, verdicts.__setitem__, verdicts)
    got: dict[int, ScanOutcome] = {}
    logs: list[tuple[list[int], set[str]]] = []
    _run_until_done(base, fds, run_as, f"{what}, with its debug log", got.__setitem__, got, logs)
    suspects = list(dict.fromkeys(fd for ran, said in logs if said for fd in ran))
    marked = _pin(base, suspects, run_as, what) if suspects else {}
    if suspects and not marked:
        # The re-scans didn't say it again (it can depend on memory or
        # timing), so which file it was is unknown: every one of them
        # stays not fully scanned, never clean.
        said = set().union(*(s for _ran, s in logs if s))
        unpinned = {f"{why}; the debug log said so for a group of files, and a re-scan couldn't tell "
                    f"which" for why in said}
        marked = dict.fromkeys(suspects, unpinned)
    for fd in fds:
        outcome = _with_debug_run(verdicts.get(fd) or _no_result(), got.get(fd) or _no_result())
        if fd in marked:
            outcome = _cut_short(outcome, marked[fd])
        settle(fd, outcome)


def _no_result() -> "ScanOutcome":
    return ScanOutcome(ScanStatus.ERROR, "clamscan: no result")


def _without_debug(base: list[str]) -> list[str]:
    return [arg for arg in base if arg != "--debug"]


def _with_debug_run(verdict: "ScanOutcome", logged: "ScanOutcome") -> "ScanOutcome":
    """A file's result with --clamscan-debug: the verdict of the run without
    --debug, plus what the debug run found that it didn't. A signature from
    either run counts. A file neither run flags is only clean if both said
    so: otherwise the run that didn't say "OK" stands (an error, or not fully
    scanned)."""
    found = list(dict.fromkeys(sig for o in (verdict, logged) if o.status is ScanStatus.INFECTED
                               for sig in o.signatures))
    if found:
        first = verdict if verdict.status is ScanStatus.INFECTED else logged
        extra = [name for name, _engine in found if name not in {n for n, _e in first.signatures}]
        raw = first.raw + (f" (and with --debug: {', '.join(extra)} FOUND)" if extra else "")
        other = logged if first is verdict else verdict
        if other.status is ScanStatus.ERROR:   # e.g. the sandbox stopped the other run: keep why
            raw += f" (the run {'with' if other is logged else 'without'} --debug: {other.raw})"
        return ScanOutcome(ScanStatus.INFECTED, raw, found[0][0], found[0][1], tuple(found[1:]))
    if verdict.status is ScanStatus.CLEAN and logged.status is not ScanStatus.CLEAN:
        return logged
    return verdict


def _pin(base: list[str], fds: list[int], run_as: tuple[int, int] | None,
         what: str) -> dict[int, set[str]]:
    """Which of `fds`, each scanned on its own, ClamAV stopped short on:
    {fd: what its debug log said}. Scans them together, then halves of
    those with something in their log, down to single files."""
    got: dict[int, ScanOutcome] = {}
    logs: list[tuple[list[int], set[str]]] = []
    _run_until_done(base, fds, run_as, f"{what}, again to find which file ClamAV stopped short on",
                    got.__setitem__, got, logs)
    said = set().union(*(s for _ran, s in logs)) if logs else set()
    if not said:
        return {}
    if len(fds) == 1:
        return {fds[0]: said}
    half = len(fds) // 2
    return {**_pin(base, fds[:half], run_as, what), **_pin(base, fds[half:], run_as, what)}


def not_all_scanned(outcome: "ScanOutcome", why: str) -> "ScanOutcome":
    """A result for a file Ensign knows ClamAV couldn't scan all of, for a
    reason of its own (`why`; a part of a split archive, say): "OK" becomes
    not fully scanned; a hit stays a hit, with the reason kept beside it
    (partly_scanned reads it back)."""
    if outcome.status == ScanStatus.CLEAN:
        return ScanOutcome(ScanStatus.INCOMPLETE, f"{outcome.raw}, but {CUT_SHORT_MARK} ({why})")
    if outcome.status == ScanStatus.INFECTED:
        return dataclasses.replace(outcome, raw=f"{outcome.raw} (and {CUT_SHORT_MARK}: {why})")
    return outcome


def _cut_short(outcome: "ScanOutcome", said: set[str]) -> "ScanOutcome":
    """A result whose debug log shows ClamAV stopped short somewhere in the
    file: "OK" becomes not fully scanned; a hit stays a hit, with a note."""
    why = "; ".join(sorted(said))
    if outcome.status == ScanStatus.CLEAN:
        return ScanOutcome(ScanStatus.INCOMPLETE,
                           f"{outcome.raw}, but {CUT_SHORT_MARK} ({why}; from its debug log)")
    if outcome.status == ScanStatus.INFECTED:
        return dataclasses.replace(outcome, raw=f"{outcome.raw} (and {CUT_SHORT_MARK}: {why})")
    return outcome


def _run_until_done(base: list[str], fds: list[int], run_as: tuple[int, int] | None,
                    what: str, settle, outcomes: dict[int, "ScanOutcome"], logs=None) -> None:
    """Run clamscan over `fds`, again and again if it dies, until every fd
    has an outcome (see scan_fds_with_clamscan). `logs`: a list to add
    (the run's fds, what its debug log says ClamAV skipped) to, per run."""
    remaining = fds
    stopped_before_any = 0   # sandbox deaths in a row before clamscan reported a file
    while remaining:
        died = _run_once(base, remaining, run_as, what, settle, outcomes, logs)
        missing = [fd for fd in remaining if fd not in outcomes]
        if not missing:
            return
        if died is None or died.startswith("couldn't run"):
            for fd in missing:
                settle(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: {died or 'no result'}"))
            return
        # The sandbox couldn't be applied, or stopped clamscan twice in a row
        # before it reported anything: that's not one file, it's every run.
        # Rerunning the rest would only fail again, once per file.
        sandbox_death = died in (_SANDBOX_FAILED, _SANDBOX_KILLED)
        stopped_before_any = stopped_before_any + 1 if sandbox_death and len(missing) == len(remaining) else 0
        if died == _SANDBOX_FAILED or stopped_before_any >= 2:
            why = ("the sandbox it runs in couldn't be applied (see Ensign's log)" if died == _SANDBOX_FAILED
                   else "the sandbox it runs in stopped it before it scanned anything, twice. "
                        + _NEW_CALL_WHY)
            for fd in missing:
                settle(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: not run: {why}"))
            log.error("%s: %s; %d file(s) not scanned", what, why, len(missing))
            return
        # It died while scanning the first file it hadn't reported.
        culprit, remaining = missing[0], missing[1:]
        if died == _SANDBOX_KILLED:
            died = _KILLED_WHY
        settle(culprit, ScanOutcome(ScanStatus.ERROR, f"clamscan: stopped while scanning this file "
                                    f"({died}); the rest of its batch was scanned again without it"))
        log.error("%s: clamscan stopped (%s); scanning the %d file(s) after it again",
                  what, died, len(remaining))


# Why the sandbox may have stopped clamscan. A crafted file can make it try
# something it never does; so can a ClamAV or C-library update that needs a
# system call the sandbox's list doesn't have yet (then every run stops).
# The kernel logs the call's number either way (audit type 1326).
_NEW_CALL_WHY = ("Most likely a ClamAV or system update needs a system call the sandbox doesn't "
                 "allow yet: update Ensign, or report it with the call's number from "
                 "`sudo journalctl -k -g type=1326`")
# What a file's error says when the sandbox stopped clamscan while it was
# scanning that file (in a batch, or alone on stdin): stopped_by_sandbox().
_STOPPED_ON_FILE = "stopped while scanning this file (the sandbox stopped it"


def stopped_by_sandbox(raw: str | None) -> bool:
    """The sandbox stopped clamscan while it scanned this one file: it made
    a system call clamscan never needs. Not said of a run stopped before it
    scanned anything, which points at the machine, not a file."""
    return bool(raw) and _STOPPED_ON_FILE in raw


_KILLED_WHY = ("the sandbox stopped it: it made a system call clamscan isn't allowed. This file may "
               "have been made to attack ClamAV, or an update needs a call the sandbox doesn't "
               "allow yet (`sudo journalctl -k -g type=1326` names it)")

# How _run_once reports the sandbox's two ways of ending clamscan.
_SANDBOX_KILLED = "clamscan was killed by SIGSYS"
_SANDBOX_EXIT = 125   # sandbox.FAILED
_SANDBOX_FAILED = f"clamscan exited with code {_SANDBOX_EXIT}"


def _run_once(base: list[str], fds: list[int], run_as: tuple[int, int] | None, what: str,
              settle, outcomes: dict[int, "ScanOutcome"], logs=None) -> str | None:
    """One clamscan run over `fds`. Each file it reports is settled as soon
    as its result is known. Returns why clamscan stopped early ("couldn't
    run: ...", or the signal or exit code that ended it) if it did, else
    None: files it didn't report are left unsettled for the caller."""
    argv, kwargs = _command(base, [f"/proc/self/fd/{fd}" for fd in fds], run_as, fds)
    lines: dict[int, list[str]] = {fd: [] for fd in fds}
    try:
        with tempfile.TemporaryFile() as err, longrun.Watch(what):  # a file, not a pipe: can't stall clamscan
            proc = subprocess.Popen(argv, pass_fds=fds, stdout=subprocess.PIPE, stderr=err,
                                    text=True, errors="replace", env=_clamscan_env(), **kwargs)
            current = None
            try:
                for line in proc.stdout:
                    match = _CLAMSCAN_LINE_RE.match(line.rstrip("\n"))
                    if not match or int(match.group(1)) not in lines:
                        continue
                    fd = int(match.group(1))
                    if current is not None and fd != current and current not in outcomes:
                        settle(current, _clamscan_verdict(lines[current], ""))
                    current = fd
                    said = match.group(2).strip()
                    lines[fd].append(said)
                    # With --allmatch a file's FOUND lines can be followed by
                    # more: only "OK" is final, and a hit is settled when
                    # clamscan moves on to the next file.
                    if said == "OK" and fd not in outcomes:
                        settle(fd, _clamscan_verdict(lines[fd], ""))
                proc.wait()
            finally:
                if proc.poll() is None:  # only if reading its output failed
                    proc.kill()
                    proc.wait()
            err.seek(0)
            stderr = _stderr_tail(err, None if logs is None else (logs, fds))
            # clamscan prints a file's line only once it is done with it, so
            # the last file it named has its verdict, even if clamscan then
            # died.
            if current is not None and current not in outcomes:
                settle(current, _clamscan_verdict(lines[current], stderr))
    except (OSError, subprocess.SubprocessError) as exc:
        return f"couldn't run: {exc}"
    code = proc.returncode
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = f"signal {-code}"
        return f"clamscan was killed by {name}"
    if code == _SANDBOX_EXIT:
        log.error("%s: %s", what, stderr.strip()[-500:] or "the sandbox couldn't be applied")
    if code not in (0, 1, 2):   # 0: clean, 1: found, 2: some errors
        return f"clamscan exited with code {code}"
    for fd in fds:   # it finished, but said nothing (final) about these
        if fd not in outcomes:
            settle(fd, _clamscan_verdict(lines[fd], stderr))
    return None


# Files handed to clamscan through memory (Scanner.run_clamscan,
# _scan_denied): only what fits in free memory beside a reserve for
# everything else on the machine, and many files together only up to
# _HANDOVER_GROUP_BYTES (one clamscan run per group). A file alone may use
# all the room there is.
_HANDOVER_GROUP_BYTES = 512 * 2**20
_HANDOVER_RESERVE_MIN = 2 * 2**30
_HANDOVER_RESERVE_FRACTION = 0.10


def handover_room() -> tuple[int, int]:
    """(bytes a group of files may hold in memory right now, bytes one file
    alone may). 0 when free memory can't be read."""
    mem = memory_available()
    if mem is None:
        return 0, 0
    available, total = mem
    reserve = max(_HANDOVER_RESERVE_MIN, int(total * _HANDOVER_RESERVE_FRACTION))
    alone = max(0, available - reserve)
    return min(_HANDOVER_GROUP_BYTES, alone), alone


def memory_copy(fd: int, start: int, length: int, owner: tuple[int, int] | None) -> int:
    """An in-memory file (memfd) holding bytes start..start+length of the
    open file `fd`, for clamscan to read. The kernel copies the bytes;
    nothing touches disk, and `fd`'s own read position is left alone.
    Readable only by `owner` (and root) when given -- the user clamscan
    runs as under sudo; otherwise by you. Raises OSError if it can't be
    made whole."""
    copy = os.memfd_create("ensign-scan", os.MFD_CLOEXEC)
    try:
        if owner is not None:
            os.fchown(copy, owner[0], owner[1])
        os.fchmod(copy, 0o400)
        done = 0
        while done < length:
            sent = os.sendfile(copy, fd, start + done, min(length - done, 64 * 2**20))
            if sent == 0:
                break
            done += sent
        if done != length:
            raise OSError(f"read {done} of {length} bytes")
    except BaseException:
        os.close(copy)
        raise
    return copy


def _scan_denied(denied: list[int], base: list[str], run_as: tuple[int, int], what: str,
                 outcomes: dict[int, "ScanOutcome"], on_result) -> None:
    """Scan the files the clamav user couldn't open (see
    scan_fds_with_clamscan): through memory, in groups as free memory
    allows, one clamscan run per group; one at a time on stdin for a file
    larger than memory allows right now."""
    def report(fd: int, outcome: "ScanOutcome") -> None:
        outcomes[fd] = outcome
        if on_result is not None:
            on_result(fd, outcome)

    pending = list(denied)
    while pending:
        room, alone = handover_room()
        group: list[tuple[int, int]] = []   # (your fd, its in-memory copy)
        used = 0
        try:
            for fd in list(pending):
                try:
                    size = os.fstat(fd).st_size
                except OSError as exc:
                    pending.remove(fd)
                    report(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand the file over ({exc})"))
                    continue
                if group and used + size > room:
                    break
                pending.remove(fd)
                if size > alone:   # too large for memory now: stdin
                    report(fd, _scan_one_via_stdin(fd, base, run_as, what))
                    continue
                try:
                    group.append((fd, memory_copy(fd, 0, size, run_as)))
                    used += size
                except OSError as exc:
                    report(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand the file over ({exc})"))
            if not group:
                continue
            yours = {copy: fd for fd, copy in group}
            copies: dict[int, ScanOutcome] = {}

            def settle(copy: int, outcome: ScanOutcome, copies=copies, yours=yours) -> None:
                copies[copy] = outcome
                report(yours[copy], outcome)

            _run_checked(base, list(yours), run_as, f"{what}, private files through memory",
                         settle, copies)
        finally:
            for _fd, copy in group:
                os.close(copy)


_ACCESS_DENIED = "Access denied"


def _scan_one_via_stdin(fd: int, base: list[str], run_as: tuple[int, int],
                        what: str) -> "ScanOutcome":
    """One file clamav can't open, given to clamscan on stdin (see
    scan_fds_with_clamscan). With --debug, twice: the verdict from a run
    without it, and the debug run's findings added (_with_debug_run)."""
    if "--debug" not in base:
        return _stdin_once(fd, base, run_as, what)
    verdict = _stdin_once(fd, _without_debug(base), run_as, what)
    return _with_debug_run(verdict, _stdin_once(fd, base, run_as, f"{what}, with its debug log"))


def _stdin_once(fd: int, base: list[str], run_as: tuple[int, int], what: str) -> "ScanOutcome":
    """One clamscan run on stdin. Ensign runs as root here, so it can reopen
    its own descriptor through /proc: same file, but a fresh read position at
    the start, independent of anything else reading `fd`."""
    try:
        reader = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    except OSError as exc:
        return ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand the file over ({exc.strerror})")
    try:
        with longrun.Watch(f"{what}, one file again through stdin"):
            argv, kwargs = _command(base, ["-"], run_as)
            result = subprocess.run(argv, stdin=reader, capture_output=True, text=True,
                                    errors="replace", umask=0o077, env=_clamscan_env(), **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        return ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't run: {exc}")
    finally:
        os.close(reader)
    if result.returncode == _SANDBOX_EXIT:
        log.error("%s: %s", what, result.stderr.strip()[-500:])
        return ScanOutcome(ScanStatus.ERROR, "clamscan: not run: the sandbox it runs in couldn't be applied "
                                             "(see Ensign's log)")
    if result.returncode == -signal.SIGSYS:
        return ScanOutcome(ScanStatus.ERROR, f"clamscan: stopped while scanning this file ({_KILLED_WHY})")
    said = [line[len("stdin: "):].strip() for line in result.stdout.splitlines()
            if line.startswith("stdin: ")]
    if "--debug" not in base:
        return _clamscan_verdict(said, result.stderr)
    # One file on its own: whatever its debug log says is about this file.
    lines = result.stderr.splitlines()
    skipped = {r for r in map(cut_short_reasons, lines) if r}
    outcome = _clamscan_verdict(said, "\n".join(x for x in lines if not x.startswith(_DEBUG_PREFIX)))
    return _cut_short(outcome, skipped) if skipped else outcome


@dataclass(frozen=True)
class ScanOutcome:
    status: ScanStatus
    raw: str
    threat_name: str | None = None
    engine: str = "clamav"   # models.ENGINE_*: which detector this answer is from
    # Every other signature found in the same content, as (name, engine):
    # ClamAV stops at the first match unless asked for all of them.
    also: tuple[tuple[str, str], ...] = ()

    @property
    def signatures(self) -> list[tuple[str, str]]:
        """Every (signature, engine) found, threat_name's first."""
        if self.threat_name is None:
            return []
        return [(self.threat_name, self.engine), *self.also]


class ClamdClient:
    def __init__(self, socket_path: str, timeout: float = 300.0):
        self.socket_path = socket_path
        self.timeout = timeout

    def _command(self, command: str, end: bytes = b"\n") -> str:
        """Send one command and read the full reply.

        clamd terminates most replies with a newline; a single recv(4096)
        can truncate long responses, so read until the reply ends with
        `end`. STATS is several lines that a busy clamd writes a few at a
        time and closes with "END": stopping at the first piece that ended
        in a newline cut it short, before its THREADS line (see max_threads).
        """
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
            # surrogateescape: a path that isn't valid UTF-8 goes to clamd as
            # its original bytes (a plain .encode() would raise on it).
            sock.sendall(f"n{command}\n".encode("utf-8", "surrogateescape"))
            chunks: list[bytes] = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                if (b"".join(chunks) if len(chunks) > 1 else data).endswith(end):
                    break
        # clamd's reply repeats the path; decode it the same way.
        return b"".join(chunks).decode("utf-8", "surrogateescape").strip()

    def ping(self) -> bool:
        """True if clamd is up and answering on the socket."""
        try:
            return self._command("PING") == "PONG"
        except OSError:
            return False

    def max_threads(self) -> int | None:
        """clamd's own MaxThreads limit, read from its STATS output.

        Sending more concurrent scans than this just queues inside the
        daemon (and overflows MaxQueue under sustained load), so it is
        the true ceiling for useful worker-pool size.
        """
        try:
            stats = self._command("STATS", end=b"END\n")
        except OSError:
            return None
        match = re.search(r"THREADS:.*?\bmax\s+(\d+)", stats)
        return int(match.group(1)) if match else None

    def version_string(self) -> str | None:
        """clamd's VERSION reply as it stands, e.g. "ClamAV 1.5.4/27455/Wed
        Nov 11 08:12:00 2026": engine, signature version, signature date.
        None if clamd doesn't answer."""
        try:
            return self._command("VERSION").strip() or None
        except OSError:
            return None

    def signature_version(self) -> int | None:
        """The loaded signature database's version number, via VERSION.

        The middle field of "ClamAV <engine>/<sig-version>/<build date>"
        (e.g. 27455). It rises with each database release, so comparing two
        of them says how many releases apart two scans were. None if clamd
        is unreachable or the response doesn't parse -- "unknown", not 0.
        """
        try:
            version = self._command("VERSION")
        except OSError:
            return None
        parts = version.split("/")
        if len(parts) < 3:
            return None
        try:
            return int(parts[-2])
        except ValueError:
            return None

    def signature_age_days(self) -> int | None:
        """Days since the loaded signature database was built, via VERSION.

        Response format: "ClamAV <engine>/<sig-version>/<build date>",
        e.g. "ClamAV 1.2.0/27455/Wed Jan 15 08:12:00 2026". Returns None
        if clamd is unreachable or the response doesn't parse -- callers
        should treat that as "unknown," not "stale."
        """
        try:
            version = self._command("VERSION")
        except OSError:
            return None
        parts = version.split("/")
        if len(parts) < 3:
            return None
        date_str = parts[-1].strip()
        try:
            built = datetime.strptime(date_str, "%a %b %d %H:%M:%S %Y")
        except ValueError:
            return None
        return (datetime.now() - built).days

    # -- what the daemon can do, and who it runs as --------------------

    def commands(self) -> set[str] | None:
        """The commands this clamd recognizes, via VERSIONCOMMANDS.

        Reply format: "ClamAV 1.5.4/27455/<date>| COMMANDS: SCAN QUIT ...".
        None if clamd is unreachable or the reply has no COMMANDS list.
        A listed command can still be switched off in clamd.conf; scan_fd()
        reports that case as an ERROR outcome rather than hiding it.
        """
        try:
            reply = self._command("VERSIONCOMMANDS")
        except OSError:
            return None
        _, sep, listed = reply.partition("COMMANDS:")
        return set(listed.split()) if sep else None

    def supports_fildes(self) -> bool:
        cmds = self.commands()
        return cmds is not None and "FILDES" in cmds

    def daemon_uid(self) -> int | None:
        """Effective UID clamd is running as right now, or None if unknown.

        Asks the kernel who is on the other end of the socket (SO_PEERCRED)
        and then reads that process's *current* UID from /proc. The /proc
        step matters: SO_PEERCRED reports credentials from when the socket
        was set up, and a clamd that starts as root and then drops to
        `User clamav` would still look like root from SO_PEERCRED alone.

        When systemd socket activation owns the socket, the peer is PID 1
        (systemd itself), so the clamd process is looked up by name instead.
        None means "couldn't tell" (no /proc access, e.g. mounted with
        hidepid), which callers must not read as "safe" or "root".
        """
        pid = None
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                      struct.calcsize("3i"))
                pid, _uid, _gid = struct.unpack("3i", raw)
        except OSError:
            return None
        if pid and pid > 1:
            uid = _effective_uid(pid)
            if uid is not None:
                return uid
        # Socket activation (pid 1) or an unreadable peer: find clamd by name.
        uids = [u for u in (_effective_uid(p) for p in _pids_named("clamd")) if u is not None]
        if not uids:
            return None
        return 0 if 0 in uids else uids[0]

    def limits(self) -> ClamdLimits:
        """clamd's MaxFileSize/MaxScanSize and signature directory, read from
        the config file the running clamd was started with. See
        read_clamd_limits(): never raises, falls back to ClamAV's defaults."""
        return read_clamd_limits(_pids_named("clamd"))

    def memory_in_use(self) -> int | None:
        """How much memory clamd holds, in bytes -- nearly all of it its loaded
        signatures, so about what each clamscan run will need too."""
        sizes = [m for m in (process_memory(pid) for pid in _pids_named("clamd")) if m]
        return max(sizes) if sizes else None

    # -- scanning ------------------------------------------------------

    def scan(self, filepath: Path | str) -> ScanOutcome:
        """Scan one file via clamd's SCAN command (path mode).

        clamd opens the path itself, so this only works for files the
        `clamav` user can read. A scan doesn't use it: verdicts come from
        clamscan.
        """
        try:
            response = self._command(f"SCAN {filepath}")
        except OSError as exc:
            return ScanOutcome(ScanStatus.ERROR, f"Scan error: {exc}")
        prefix = f"{filepath}: "
        verdict = response[len(prefix):] if response.startswith(prefix) else response
        return _outcome(response, verdict)

    def scan_fd(self, fd: int, label: str) -> ScanOutcome:
        """Scan an already-open file by passing its descriptor (FILDES).

        `fd` must be a read-only descriptor for a regular file, opened by
        the caller (fsutil.open_for_scan does both checks). The command
        and the descriptor go in two sends, the way clamd's own clients do
        it: "zFILDES\\0", then one dummy byte carrying the fd as SCM_RIGHTS
        ancillary data. The kernel gives clamd its own copy of the
        descriptor; the caller still owns and closes `fd`.

        clamd never replies if the descriptor doesn't arrive -- it just
        waits -- so the socket timeout is what ends a stuck request.
        `label` (normally the path) replaces clamd's "fd[N]" in the reply.
        """
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(b"zFILDES\0")
                socket.send_fds(sock, [b"\0"], [fd])
                chunks: list[bytes] = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                    if data.endswith(b"\0"):
                        break
        except OSError as exc:
            return ScanOutcome(ScanStatus.ERROR, f"{label}: Scan error (fd passing): {exc} ERROR")
        response = b"".join(chunks).rstrip(b"\0").decode(errors="replace").strip()
        if not response:
            return ScanOutcome(ScanStatus.ERROR, f"{label}: no reply from clamd ERROR")
        # The verdict is read from clamd's own "fd[N]: ..." reply, before the
        # path goes in: the path is chosen by whoever named the file.
        match = _FD_LABEL_RE.match(response)
        verdict = response[match.end():] if match else response
        return _outcome(f"{label}: {verdict}" if match else response, verdict)


def _outcome(response: str, verdict: str) -> ScanOutcome:
    """Turn one clamd scan reply into a ScanOutcome.

    `response` is the whole reply, stored as the scan result. `verdict` is
    that reply with the file's label taken off the front ("OK",
    "Win.Test.EICAR_HDB-1 FOUND", "Access denied. ERROR"), and is the only
    part read: the label is the filename, and a file can be named
    "x: PUA.Harmless FOUND y.exe" to pass off a real detection as a
    harmless one, or named "FOUND.txt" to turn an error into an infection.
    clamd's own words always come last, so they are read from the end.
    """
    verdict = verdict.strip()
    if verdict == "OK":
        return ScanOutcome(ScanStatus.CLEAN, response)
    if verdict.endswith(" FOUND"):
        threat = verdict[: -len(" FOUND")].strip() or "Unknown"
        return ScanOutcome(ScanStatus.INFECTED, response, threat)
    return ScanOutcome(ScanStatus.ERROR, response)


def _effective_uid(pid: int) -> int | None:
    """A process's effective UID from /proc/<pid>/status ("Uid:" line:
    real, effective, saved, filesystem). None if it can't be read."""
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[2])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _pids_named(name: str) -> list[int]:
    """PIDs whose /proc/<pid>/comm is exactly `name`."""
    pids = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm") as f:
                if f.read().strip() == name:
                    pids.append(int(entry))
        except OSError:
            continue
    return pids

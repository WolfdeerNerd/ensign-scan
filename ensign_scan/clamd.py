"""Minimal clamd unix-socket client, plus a clamscan CLI fallback.

How clamd gets at a file
------------------------
clamd runs as its own unprivileged user (`clamav`), not as you. There are
two ways to hand it a file:

  * SCAN <path>  -- clamd opens the path itself, as `clamav`. Anything
                    `clamav` can't read comes back "Permission denied",
                    and the only fix is granting `clamav` standing read
                    access (ACLs), which reaches far more than one file.
  * FILDES       -- Ensign opens the file as you, then passes clamd the
                    already-open descriptor over the Unix socket
                    (SCM_RIGHTS). The kernel checked *your* permission at
                    open(); clamd gets a handle to that one file, for that
                    one scan, and no permission on anything. This is what
                    `clamdscan --fdpass` does.

Ensign uses FILDES whenever clamd supports it, and falls back to SCAN
(with a warning) when it doesn't. It refuses to send anything to a clamd
running as root: clamd parses untrusted files, and ClamAV itself advises
against running it as root.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import longrun
from .models import ScanStatus

# clamd labels a FILDES reply with its own descriptor number ("fd[10]: OK"),
# not a path. Swapped for the real path so stored results and reports read
# the same whichever way a file was scanned.
_FD_LABEL_RE = re.compile(r"^fd\[\d+\]: ")

# clamscan's and clamd's name for "this file went past a scan limit, so it
# was not (fully) scanned" when AlertExceedsMax / --alert-exceeds-max is on:
# Heuristics.Limits.Exceeded.MaxFileSize, .MaxScanSize, .MaxRecursion, ...
# Reported as FOUND, but it is not an infection.
LIMITS_EXCEEDED_PREFIX = "Heuristics.Limits.Exceeded"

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


def clamscan_cli_available() -> bool:
    return shutil.which("clamscan") is not None


# --- clamd's size limits ------------------------------------------------------
#
# A file larger than clamd's MaxFileSize, or with more data than MaxScanSize,
# is not scanned -- and clamd still answers "OK" for it, unless the admin set
# AlertExceedsMax. So Ensign reads the limits from clamd's config and sends
# larger files to clamscan instead, with the limits switched off.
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

# Where distributions put clamd's config, for when clamd's command line
# doesn't say (Arch, Debian/Ubuntu: clamd.conf; Fedora: clamd.d/scan.conf).
_CONFIG_CANDIDATES = ("/etc/clamav/clamd.conf", "/etc/clamd.d/scan.conf", "/etc/clamd.conf")
_SIZE_RE = re.compile(r"^(\d+)([kKmMgG]?)$")
_SIZE_UNITS = {"": 1, "k": 2**10, "m": 2**20, "g": 2**30}
_CLAMSCAN_LINE_RE = re.compile(r"^/proc/self/fd/(\d+): (.*)$")

# clamd.conf settings that make clamd keep what it reads somewhere it
# outlives the scan. Ensign scans credential files too (keeping no hash of
# them), so these are worth knowing about. All are off by default
# (clamd.conf(5)); Ensign only reports them, it never edits clamd.conf.
CONTENT_RISKS = {
    "LeaveTemporaryFiles": "keeps the temporary files clamd unpacks from what it scans (archives, documents) on disk",
    "ForceToDisk": "writes what it scans to a temporary file first, instead of scanning it in memory",
    "GenerateMetadataJson": "writes a metadata.json describing each scanned file (kept with LeaveTemporaryFiles)",
    "LogClean": "logs every file it scans, clean ones included",
    "Debug": "writes debug output, which can include details of the files it scans",
    "ExtendedDetectionInfo": "logs the size and hash of each file it finds infected",
}
_YES = ("yes", "true", "1")


@dataclass(frozen=True)
class ClamdLimits:
    max_file_size: int           # bytes; 0 = no limit set (ClamAV's own ceiling still applies)
    max_scan_size: int           # bytes; 0 = no limit set
    database_dir: str | None     # clamd's DatabaseDirectory, so clamscan uses the same signatures
    alert_exceeds_max: bool
    source: str                  # the config file read, or why the defaults are in use
    pcre_max_file_size: int = DEFAULT_PCRE_MAX_FILE_SIZE  # bytes; 0 = no limit
    content_risks: tuple[str, ...] = ()  # the CONTENT_RISKS settings that are on

    @property
    def scan_limit(self) -> int:
        """Files of this size or larger go to clamscan instead of clamd."""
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
        content_risks=tuple(k for k in CONTENT_RISKS if values.get(k.lower(), "").lower() in _YES),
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
    """clamd's limits, from the config the running clamd was started with
    (its command line), else the distribution's usual path, else ClamAV's
    defaults. Never raises: unknown limits mean the defaults, which can only
    send more files to clamscan, not fewer -- unless clamd was given higher
    limits in a config Ensign can't see; then clamd scans those files itself."""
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

def memory_available() -> tuple[int, int] | None:
    """(MemAvailable, MemTotal) in bytes, from /proc/meminfo. MemAvailable is
    the kernel's own estimate of what can be used without swapping. None if
    it can't be read."""
    values = {}
    try:
        with open("/proc/meminfo", encoding="ascii", errors="replace") as f:
            for line in f:
                key, _, rest = line.partition(":")
                if key in ("MemAvailable", "MemTotal"):
                    values[key] = int(rest.split()[0]) * 1024  # reported in kB
    except (OSError, ValueError, IndexError):
        return None
    if len(values) < 2:
        return None
    return values["MemAvailable"], values["MemTotal"]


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


# --- clamscan, for what clamd won't scan --------------------------------------

def clamscan_temp_dir() -> str:
    """Where clamscan unpacks archives. clamscan's own default is /tmp, which
    on many systems (Arch among them) is held in RAM: several clamscans
    unpacking large archives there would use memory outside Ensign's budget.
    /var/tmp is on disk and writable by everyone. Not clamd's
    TemporaryDirectory: that is often writable only by the clamav user,
    and clamscan runs as you unless Ensign runs as root."""
    return "/var/tmp" if os.path.isdir("/var/tmp") else "/tmp"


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
    threats = list(dict.fromkeys(t for t in found if not t.startswith(LIMITS_EXCEEDED_PREFIX)))
    if threats:   # with --allmatch, every signature that matched, one line each
        return ScanOutcome(ScanStatus.INFECTED, raw, threats[0],
                           also=tuple((t, "clamav") for t in threats[1:]))
    if found:  # only a limits alert: ClamAV didn't (fully) scan it
        return ScanOutcome(ScanStatus.INCOMPLETE, raw, found[0])
    if said and said[-1] == "OK":
        return ScanOutcome(ScanStatus.CLEAN, raw)
    errors = stderr.strip().splitlines()
    detail = said[-1] if said else (errors[-1] if errors else "no output")
    return ScanOutcome(ScanStatus.ERROR, f"clamscan: {detail}")


def scan_fds_with_clamscan(
    fds: list[int], limits: ClamdLimits, run_as: tuple[int, int] | None = None,
    on_result=None, max_scantime_ms: int | None = None, label: str | None = None,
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
    capability that could allow it. Those files come back "Access denied";
    each is then scanned again on its own, fed to clamscan on stdin from
    Ensign's own descriptor, still as clamav. clamscan copies stdin to a
    temporary file in its tempdir first; it is created readable by clamav
    only (umask 077) and deleted after the scan. It costs one clamscan run
    per such file, so only those files take this path.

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

    Inside archives, the number of files and the nesting depth are lifted
    too: every file in an archive is scanned (--max-files=0), as deep as
    ClamAV allows (CLAMAV_MAX_RECURSION). Past that depth, ClamAV reports
    the archive as not fully scanned. The other limits inside a file
    (embedded programs, HTML and script normalisation, PCRE) keep ClamAV's
    values: they guard memory, and hitting one is reported, never clean.

    --allmatch: every signature that matches a file is reported, not only
    the first, so a false positive you allowed can't hide a second,
    different detection in the same content.

    Returns an outcome per fd; "raw" is clamscan's line(s) for that file.
    """
    if max_scantime_ms is not None and max_scantime_ms < 0:
        raise ValueError("max_scantime_ms must be 0 (no limit) or a positive number of milliseconds")
    argv = ["clamscan", "--no-summary", "--stdout",
            "--max-filesize=0", "--max-scansize=0", "--pcre-max-filesize=0",
            "--max-files=0", f"--max-recursion={CLAMAV_MAX_RECURSION}",
            "--allmatch", "--alert-exceeds-max", f"--tempdir={clamscan_temp_dir()}"]
    if max_scantime_ms is not None:
        argv.append(f"--max-scantime={int(max_scantime_ms)}")
    if limits.database_dir:
        argv.append(f"--database={limits.database_dir}")
    base = list(argv)
    argv += [f"/proc/self/fd/{fd}" for fd in fds]
    kwargs = {}
    if run_as is not None:
        kwargs = {"user": run_as[0], "group": run_as[1], "extra_groups": []}

    outcomes: dict[int, ScanOutcome] = {}
    lines: dict[int, list[str]] = {fd: [] for fd in fds}
    denied: list[int] = []   # clamav couldn't read these: scanned again through stdin

    def settle(fd: int, outcome: ScanOutcome) -> None:
        outcomes[fd] = outcome
        if (run_as is not None and outcome.status is ScanStatus.ERROR
                and outcome.raw.endswith(_ACCESS_DENIED)):
            denied.append(fd)
            return  # reported once the stdin scan has the real answer
        if on_result is not None:
            on_result(fd, outcome)

    stderr = ""
    what = label or f"clamscan of {len(fds)} file{'' if len(fds) == 1 else 's'}"
    try:
        with tempfile.TemporaryFile() as err, longrun.Watch(what):  # a file, not a pipe: can't stall clamscan
            proc = subprocess.Popen(argv, pass_fds=fds, stdout=subprocess.PIPE, stderr=err,
                                    text=True, errors="replace", **kwargs)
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
            stderr = err.read().decode("utf-8", "replace")
            # clamscan prints a file's line only once it is done with it, so
            # the last file it named has its verdict, even if clamscan then
            # died.
            if current is not None and current not in outcomes:
                settle(current, _clamscan_verdict(lines[current], stderr))
    except (OSError, subprocess.SubprocessError) as exc:
        stderr = f"couldn't run: {exc}"

    for fd in fds:  # anything clamscan never got to
        if fd not in outcomes:
            if stderr.startswith("couldn't run"):
                settle(fd, ScanOutcome(ScanStatus.ERROR, f"clamscan: {stderr}"))
            else:
                settle(fd, _clamscan_verdict(lines[fd], stderr))
    for fd in denied:
        outcome = _scan_one_via_stdin(fd, base, run_as, what)
        outcomes[fd] = outcome
        if on_result is not None:
            on_result(fd, outcome)
    return outcomes


_ACCESS_DENIED = "Access denied"


def _scan_one_via_stdin(fd: int, base: list[str], run_as: tuple[int, int],
                        what: str) -> "ScanOutcome":
    """One file clamav can't open, given to clamscan on stdin (see
    scan_fds_with_clamscan). Ensign runs as root here, so it can reopen its
    own descriptor through /proc: same file, but a fresh read position at
    the start, independent of anything else reading `fd`."""
    try:
        reader = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    except OSError as exc:
        return ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't hand the file over ({exc.strerror})")
    try:
        with longrun.Watch(f"{what}, one file again through stdin"):
            result = subprocess.run(base + ["-"], stdin=reader, capture_output=True, text=True,
                                    errors="replace", umask=0o077,
                                    user=run_as[0], group=run_as[1], extra_groups=[])
    except (OSError, subprocess.SubprocessError) as exc:
        return ScanOutcome(ScanStatus.ERROR, f"clamscan: couldn't run: {exc}")
    finally:
        os.close(reader)
    said = [line[len("stdin: "):].strip() for line in result.stdout.splitlines()
            if line.startswith("stdin: ")]
    return _clamscan_verdict(said, result.stderr)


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
        `clamav` user can read. Used only when clamd doesn't support
        FILDES; scan_fd() is the normal path.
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

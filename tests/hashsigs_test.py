"""ClamAV's whole-file hash signatures, for files too large for ClamAV.

Checks hashsigs.py against a made-up database folder: a signed .cvd and
loose files, like the ones freshclam and users put there.

    python3 tests/hashsigs_test.py
"""
import sys as _sys_path
from pathlib import Path as _Path

_sys_path.path.insert(0, str(_Path(__file__).resolve().parent.parent))

import gzip  # noqa: E402
import io  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from ensign_scan import hashsigs  # noqa: E402

MD5_A = "a" * 32
MD5_B = "b" * 32
SHA1_C = "c" * 40
SHA256_D = "d" * 64
SHA256_E = "e" * 64
BIG = hashsigs.LARGE + 5


def cvd(members: dict[str, str]) -> bytes:
    """A .cvd: a 512-byte header, then a gzipped tar of the members."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    header = b"ClamAV-VDB:01 Jan 2026 00-00 +0000:27000:100:90:x:x:x:0".ljust(512, b" ")
    return header + gzip.compress(raw.getvalue())


with tempfile.TemporaryDirectory() as d:
    db, data = Path(d, "clamav"), Path(d, "data")
    db.mkdir()
    (db / "daily.cvd").write_bytes(cvd({
        "daily.hdb": "\n".join([
            f"{MD5_A}:*:Win.Test.AnySize-1-0:73",      # any size: kept
            f"{MD5_B}:1024:Win.Test.Small-2-0",        # a size ClamAV scans itself: dropped
            f"{'f' * 32}:*:Win.Test.Future-3-0:999",   # needs a newer engine: dropped
            f"{'0' * 32}:*:Win.Test.Ignored-4-0",      # on the ignore list: dropped
            "not a signature line",
        ]),
        "daily.hsb": f"{SHA1_C}:{BIG}:Win.Test.Sha1Big-5-0\n{SHA256_D}:*:Win.Test.Sha256-6-0\n",
        "daily.ign2": "Win.Test.Ignored-4-0\n",
        "daily.sfp": f"{SHA256_E}:*:Allowed.Anywhere\n",
    }))
    (db / "local.hdb").write_text(f"{MD5_B}:*:Local.Test\n")   # not signed: ClamAV adds .UNOFFICIAL

    sigs = hashsigs.read(db)
    assert sigs.count == 4, sigs.signatures
    assert sigs.signatures["md5"][MD5_A] == [("Win.Test.AnySize-1-0", None)], "signed: name kept"
    assert sigs.signatures["md5"][MD5_B] == [("Local.Test.UNOFFICIAL", None)], \
        "the sized signature is dropped; the loose one is named the way ClamAV names it"
    assert sigs.signatures["sha1"][SHA1_C] == [("Win.Test.Sha1Big-5-0", BIG)]
    assert sigs.algorithms() == {"md5", "sha1", "sha256"}
    print("reading signatures test passed ✓")

    # --- matching, as ClamAV would ------------------------------------------------------------
    assert sigs.match({"md5": MD5_A}, BIG) == ("Win.Test.AnySize-1-0", "md5")
    assert sigs.match({"md5": MD5_A.upper()}, BIG) == ("Win.Test.AnySize-1-0", "md5"), "case doesn't matter"
    assert sigs.match({"sha1": SHA1_C}, BIG) == ("Win.Test.Sha1Big-5-0", "sha1")
    assert sigs.match({"sha1": SHA1_C}, BIG + 1) is None, "a sized signature needs the exact size"
    assert sigs.match({"md5": "9" * 32, "sha256": SHA256_D}, BIG) == ("Win.Test.Sha256-6-0", "sha256")
    assert sigs.match({"md5": MD5_A, "sha256": SHA256_E}, BIG) is None, \
        "a file on ClamAV's allowlist isn't flagged, whichever signature matches it"
    assert sigs.match({"md5": "9" * 32}, BIG) is None
    print("matching test passed ✓")

    # --- read from ClamAV's databases every time: never a copy in the data folder -------------
    first = hashsigs.load(db)
    assert first.signatures == sigs.signatures and first.allowed == sigs.allowed
    (db / "local.hdb").write_text(f"{MD5_B}:*:Local.Test\n{'1' * 32}:*:Local.New\n")
    assert hashsigs.load(db).count == 5, "a change to the databases is seen at once"
    # The cache older versions kept, in your data folder: deleted by the sweep, never read.
    from ensign_scan import bigrules
    from ensign_scan.config import Config
    from ensign_scan.scanner import Scanner
    old_cache = bigrules.rules_dir(data) / hashsigs.OLD_CACHE_NAME
    old_cache.parent.mkdir(parents=True, exist_ok=True)
    old_cache.write_text('{"version": 1, "signatures": {}, "allowed": {}}')
    s = Scanner(Config(db_url=f"sqlite:///{data}/system.db", log_file=data / "e.txt"))
    assert s.config.data_dir == data
    s._rules_db_dir = lambda: db
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        s._load_hash_sigs()
    assert s._hash_sigs.count == 5 and not old_cache.exists(), "the old cache isn't read, and is gone"
    print("no cache test passed ✓")

    # --- a folder with no hash signatures at all ---------------------------------------------
    empty = Path(d, "empty")
    empty.mkdir()
    none = hashsigs.read(empty)
    assert none.count == 0 and none.algorithms() == set() and none.match({"md5": MD5_A}, BIG) is None
    print("no signatures test passed ✓")

print("\nAll hash signature tests passed ✓")

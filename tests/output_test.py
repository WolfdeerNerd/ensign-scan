"""What the reports look like when copied out of a terminal.

  * A path is never broken across lines, however long: a broken path is
    broken when pasted (into --allow, say). The terminal still wraps it on
    screen; Rich doesn't insert line breaks into it.
  * Notes (the ↳ and › lines) aren't padded with spaces to the window edge.
  * Signature descriptions decoded from a name read as plain sentences: what
    ClamAV looks for, what the signature is for, the family, the number.

    python3 tests/output_test.py
"""
from __future__ import annotations

import sys as _sys_path
from pathlib import Path as _Path

# Run against THIS checkout, never an installed copy of Ensign.
ROOT = _Path(__file__).resolve().parent.parent
_sys_path.path.insert(0, str(ROOT))

import contextlib  # noqa: E402
import io  # noqa: E402
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

from sqlalchemy.orm import Session  # noqa: E402

from ensign_scan import allowlist, reports  # noqa: E402
from ensign_scan.db import make_engine  # noqa: E402
from ensign_scan.explanations import explain_threat  # noqa: E402
from ensign_scan.models import Allowance, FileRecord, ScanStatus, utcnow  # noqa: E402


def captured(fn, *args, **kwargs) -> str:
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        fn(*args, **kwargs)
    return buf.getvalue()


with tempfile.TemporaryDirectory() as d:
    engine = make_engine(f"sqlite:///{d}/system.db")
    # Made-up paths, long enough that a terminal would have to wrap them.
    deep = Path(d, "cache", "example-org___sample_corpus", "default", "0.0.0",
                "0123456789abcdef0123456789abcdef01234567",
                "sample_corpus-train-00002-of-00005.arrow")
    huge = Path(d, "games", "common", "Example Game Title", "ExampleGame", "Content",
                "Paks", "pakchunk0-Windows-with-a-much-longer-name-than-fits-on-a-line.ucas")
    allowed = Path(d, "data", "archive_old", "a-rather-long-training-file-name-for-a-dataset-split.txt")
    with Session(engine) as session:
        session.add_all([
            FileRecord(filepath=str(deep), filename=deep.name, file_hash="a" * 64, file_size=1,
                       scan_status=ScanStatus.INFECTED.value, threat_name="Js.Downloader.Jsdownloader-6260766-0",
                       scan_result="clamscan: Js.Downloader.Jsdownloader-6260766-0 FOUND", last_scanned=utcnow()),
            FileRecord(filepath=str(huge), filename=huge.name, file_hash="b" * 64, file_size=17 * 2**30,
                       scan_status=ScanStatus.INCOMPLETE.value,
                       threat_name="Heuristics.Limits.Exceeded.MaxFileSize",
                       scan_result="clamscan: Heuristics.Limits.Exceeded.MaxFileSize FOUND"),
            FileRecord(filepath=str(allowed), filename=allowed.name, file_hash="c" * 64, file_size=1,
                       scan_status=ScanStatus.ALLOWED.value, threat_name="Email.Phishing.DblDom-16",
                       scan_result="clamscan: Email.Phishing.DblDom-16 FOUND"),
            Allowance(file_hash="c" * 64, threat_name="Email.Phishing.DblDom-16", filepath=str(allowed),
                      allowed_at=utcnow()),
        ])
        session.commit()

    outputs = {
        "list_infected": captured(reports.list_infected, engine),
        "incomplete_report": captured(reports.incomplete_report, engine),
        "allowed_report": captured(allowlist.allowed_report, engine),
        "list_allowed": captured(allowlist.list_allowed, engine),
    }
    for where, path in (("list_infected", deep), ("incomplete_report", huge),
                        ("allowed_report", allowed), ("list_allowed", allowed)):
        out = outputs[where]
        assert str(path) in out, f"{where}: the path must come out in one piece:\n{out}"
    print("unbroken paths test passed ✓")

    # Padding means a run of spaces to the window edge. (Word-wrapped prose
    # ends each line on the one space it broke at; that's harmless.)
    for where, out in outputs.items():
        padded = [line for line in out.splitlines() if line.endswith("  ")]
        assert not padded, f"{where}: lines padded with trailing spaces: {padded[:3]!r}"
    print("no trailing padding test passed ✓")

    # Each flagged file is its own block: details indented under the path.
    lines = outputs["list_infected"].splitlines()
    at = next(i for i, line in enumerate(lines) if line.startswith("  File: "))
    block = lines[at + 1:at + 4]
    assert block[0].startswith("      Scanned: ") and block[0].endswith(" UTC"), block
    assert block[1].startswith("      Details: clamscan: "), block
    assert block[2].startswith("      › Context: "), block
    print("file blocks test passed ✓")

# A file several signatures flag, under a group whose note is reassuring
# (the Windows hint). Made-up file; real ClamAV signature names.
with tempfile.TemporaryDirectory() as d:
    from ensign_scan.models import Finding
    engine = make_engine(f"sqlite:///{d}/system.db")
    many = Path(d, "data", "example_training_part2.txt")
    first = "Win.Worm.Autorun-456"
    others = ["Win.Worm.Autorun-330", "Win.Trojan.Autorun-378", "Py.Backdoor.MetasploitPayload-9875064-0",
              "Txt.Exploit.MSShellcode-9951540-2", "Txt.Downloader.Generic-5657814-0",
              "Js.Downloader.Generic-6296420-0", "Vbs.Downloader.VBDownloader-6486516-0"]
    said = [first] * 4 + others
    raw = "clamscan: " + " / ".join(f"{name} FOUND" for name in said)
    assert len(raw) > 200, "long enough that the old 200-character cut would have hit it"
    with Session(engine) as session:
        record = FileRecord(filepath=str(many), filename=many.name, file_hash="d" * 64, file_size=1,
                            scan_status=ScanStatus.INFECTED.value, threat_name=first,
                            scan_result=raw, last_scanned=utcnow())
        session.add(record)
        session.flush()
        session.add_all([Finding(file_id=record.id, engine="clamav", signature=name,
                                 content_hash="d" * 64) for name in [first] + others])
        session.commit()
    out = captured(reports.list_infected, engine)
    lines = out.splitlines()

    # Details: nothing cut off, repeats counted, wrapped lines under the value.
    at = next(i for i, line in enumerate(lines) if line.startswith("      Details: "))
    end = next(i for i in range(at + 1, len(lines)) if not lines[i].startswith(" " * 15))
    details = " ".join(line.strip() for line in lines[at:end])
    assert end - at == 1 + len(others), "one clamscan line per line"
    assert f"{first} FOUND ×4" in details and details.count(first) == 1, details
    for name in others:
        assert f"{name} FOUND" in details, f"{name} missing from the details: {details}"
    assert details.endswith("Vbs.Downloader.VBDownloader-6486516-0 FOUND"), details
    print("details not cut test passed ✓")

    # Also flagged by: one signature per line, lined up under the first.
    at = next(i for i, line in enumerate(lines) if "Also flagged by: " in line)
    column = lines[at].index("Also flagged by: ") + len("Also flagged by: ")
    shown_list = [lines[at][column:]] + lines[at + 1:at + len(others)]
    assert [entry.strip().rstrip(",") for entry in shown_list] == others, shown_list
    assert all(line.startswith(" " * column) and not line[column].isspace()
               for line in lines[at + 1:at + len(others)]), shown_list
    print("one signature per line test passed ✓")

    # The Windows hint is about the group's signature: it must say it
    # doesn't cover the Python, text and script ones (Win.* share it).
    note = " ".join(line.strip() for line in lines[at + len(others):at + len(others) + 4])
    assert f"The hint above is about {first} only" in note, note
    assert "5 other signatures" in note, note
    print("hint scope test passed ✓")

d = explain_threat("Email.Downloader.Generic-5657809-0").description
assert d == ("ClamAV matched a pattern it uses for downloader code: code that fetches more malware "
             "from the internet once it runs. This signature is for email (messages and their "
             "attachments). Family name: Generic, ClamAV's catch-all name rather than one specific "
             "strain. Signature number 5657809, revision 0."), d
d = explain_threat("Email.Phishing.DblDom-16").description
assert "for phishing:" in d and "The -16 at the end is the signature's revision." in d, d
d = explain_threat("Win.Exploit.CVE_2020_1234-1").description
assert "for an exploit:" in d and "It refers to CVE-2020-1234, a known vulnerability." in d, d
assert "Family name: Generic, ClamAV's catch-all" not in explain_threat("Js.Downloader.Foo-1-0").description
d = explain_threat("Win.Weird.Thing-5-0").description
assert "'Weird' (a category Ensign has no description for)" in d, "an unknown category is said, not guessed"
d = explain_threat("Win.Worm.Autorun-456").description
assert "for a worm:" in d and "no description" not in d, d
assert "for a tool:" in explain_threat("Win.Tool.Example-1-0").description
for name in ("Email.Downloader.X-1-0", "Html.Phishing.X-1-0", "Ios.Trojan.X-1-0", "Andr.Spyware.X-1-0"):
    assert not explain_threat(name).description.startswith(("A ", "An ")), "no article to get wrong"
print("plain descriptions test passed ✓")

print("\nAll output tests passed ✓")

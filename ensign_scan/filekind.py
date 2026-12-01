"""What a file is, from its first bytes rather than its name.

A name is whoever made the file's choice: a Windows program renamed to
"texture.dat", or a Linux one with no extension at all, looks like data by
name. The first bytes say what the system would treat it as. The scan reads
them from the same open file it hashes and scans (scanner.py), so the kind
recorded is the kind of the content recorded; nothing opens the file again.

Kinds (models.FileRecord.file_kind):

  program  a Windows or DOS program ("MZ") or a Linux one (ELF)
  script   starts with "#!", which makes it runnable as a script
  zip      a zip archive (also .jar, and many games' .pak); whether it's
           password-protected is in its directory, read by the Steam watch
  ""       read, and none of these
  NULL     never read this way: scanned before kinds were recorded, or not
           readable, so not known (never taken as "none of these")
"""
from __future__ import annotations

PROGRAM = "program"
SCRIPT = "script"
ZIP = "zip"
NONE = ""

HEAD_BYTES = 4   # enough for every check below


def kind(head: bytes) -> str:
    """The kind of a file whose first bytes are `head` (an empty file is NONE)."""
    if head[:2] == b"MZ" or head[:4] == b"\x7fELF":
        return PROGRAM
    if head[:2] == b"#!":
        return SCRIPT
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):   # a local file header, or an empty archive
        return ZIP
    return NONE

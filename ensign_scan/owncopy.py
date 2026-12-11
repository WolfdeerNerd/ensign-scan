"""The helper process that copies one of Ensign's own SQLite files (owndb.py).

Run as `python -I -S owncopy.py HANDLE SOCKET DEV INO FOLDER`, with HANDLE an
O_PATH descriptor of the file and SOCKET one end of a socket pair. It reopens
that exact inode for reading, checks it's the regular file Ensign saw (device
and inode), copies it into a nameless file in FOLDER (O_TMPFILE: no name,
gone when the last descriptor closes), and sends that file's descriptor back
with the word "ok". Anything else goes back as "error: reason".

It runs in its own process for one reason: POSIX locks belong to a process,
so its close() of the database can't drop the locks Ensign's connections
hold. It parses nothing, so it has no sandbox of its own. Standard library
only, no Ensign imports: -I -S keeps the environment and site packages out."""

import os
import socket
import stat
import sys

_CHUNK = 64 * 2**20
# copy_file_range can't do this pair (another filesystem, or no support):
# the same copy, by read and write.
_NO_RANGE = {18, 38, 22, 95}   # EXDEV, ENOSYS, EINVAL, EOPNOTSUPP


def _copy(src: int, dst: int) -> None:
    # os.copy_file_range is there only when Python was built with a C
    # library that has it: without it, the same copy by read and write.
    ranged = hasattr(os, "copy_file_range")
    while True:
        if ranged:
            try:
                n = os.copy_file_range(src, dst, _CHUNK)
            except OSError as exc:
                if exc.errno not in _NO_RANGE:
                    raise
                ranged = False
                continue
        else:
            data = os.read(src, _CHUNK)
            n = len(data)
            view = memoryview(data)
            while view:
                view = view[os.write(dst, view):]
        if n == 0:
            return


def main(argv: list[str]) -> int:
    handle, sock_fd, dev, ino, folder = int(argv[1]), int(argv[2]), int(argv[3]), int(argv[4]), argv[5]
    sock = socket.socket(fileno=sock_fd)
    try:
        src = os.open(f"/proc/self/fd/{handle}",
                      os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            st = os.fstat(src)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("it isn't a regular file any more")
            if (st.st_dev, st.st_ino) != (dev, ino):
                raise ValueError("it changed between Ensign's check and the copy")
            dst = os.open(folder, os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600)
            try:
                _copy(src, dst)
                os.lseek(dst, 0, os.SEEK_SET)
                socket.send_fds(sock, [b"ok"], [dst])
            finally:
                os.close(dst)
        finally:
            os.close(src)
    except (OSError, ValueError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        if isinstance(exc, OSError) and exc.errno == 95:   # EOPNOTSUPP from O_TMPFILE
            reason = "the filesystem can't make a nameless temporary file there"
        try:
            sock.sendall(f"error: {reason}".encode())
        except OSError:
            pass
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

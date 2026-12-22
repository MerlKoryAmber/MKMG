"""Root end of the server console (ADR-0030): one terminal with ``/bin/login`` on a local socket.

systemd (``mkmg-terminal.socket``, 0660 root:mkmg, at most two connections) starts one process per terminal.
It takes no command and no user name: whoever connects gets the login prompt of the system and nothing else.
Only the standard library is used, so the window opens at once.

From the console: one JSON line ``{"host", "rows", "cols"}``, then frames — a type byte (``d`` typed text,
``r`` window size ``rows,cols``), four bytes of length, the payload. To the console: the raw output.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import sys
import time

LOGIN = "/bin/login"
MAX_FRAME = 64 * 1024
MAX_WAITING = 1024 * 1024  # typed text a stuck program has not read
ENV = {"TERM": "xterm-256color", "PATH": "/usr/sbin:/usr/bin", "LANG": "C.UTF-8"}


class Bad(ValueError):
    """The other end does not speak the protocol."""


def header(line: bytes) -> tuple[str, int, int]:
    try:
        got = json.loads(line)
        host = str(ipaddress.ip_address(got["host"].partition("%")[0]))
        return host, *size(got["rows"], got["cols"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Bad("header") from exc


def size(rows: object, cols: object) -> tuple[int, int]:
    if type(rows) is not int or type(cols) is not int or not (1 <= rows <= 500 and 1 <= cols <= 1000):
        raise Bad("size")
    return rows, cols


def frame(kind: bytes, payload: bytes) -> bytes:
    return kind + struct.pack("!I", len(payload)) + payload


def frames(buf: bytearray) -> list[tuple[bytes, bytes]]:
    """Whole frames at the start of ``buf`` (removed from it)."""
    out = []
    while len(buf) >= 5:
        n = struct.unpack("!I", buf[1:5])[0]
        if buf[:1] not in (b"d", b"r") or n > MAX_FRAME:
            raise Bad("frame")
        if len(buf) < 5 + n:
            break
        out.append((bytes(buf[:1]), bytes(buf[5:5 + n])))
        del buf[:5 + n]
    return out


def _resize(fd: int, rows: int, cols: int) -> None:
    import fcntl
    import termios

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def _header_line(sock: socket.socket) -> bytes:
    """Byte by byte: what follows the line belongs to the frames."""
    line = b""
    while not line.endswith(b"\n"):
        c = sock.recv(1)
        if not c or len(line) > 1024:
            raise Bad("header")
        line += c
    return line


def _ended(pid: int) -> bool:
    """Has the login ended (left unreaped: its number stays ours until _end)."""
    return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _relay(sock: socket.socket, fd: int, pid: int) -> None:
    os.set_blocking(fd, False)
    got, waiting = bytearray(), bytearray()
    while True:
        readable, writable, _ = select.select([sock, fd], [fd] if waiting else [], [], 1)
        if not readable and _ended(pid):  # a program left behind may hold the terminal open
            return
        if fd in readable:
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                data = None
            except OSError:  # EIO: nobody holds the terminal
                data = b""
            if data == b"":
                if _ended(pid):
                    return
                time.sleep(0.05)  # login closes the terminal for a moment and opens it again (vhangup)
            if data:
                sock.sendall(data)
        if sock in readable:
            data = sock.recv(65536)
            if not data:
                return
            got += data
            for kind, payload in frames(got):
                if kind == b"d":
                    waiting += payload
                else:
                    try:
                        rows, cols = (int(x) for x in payload.split(b","))
                    except ValueError as exc:
                        raise Bad("size") from exc
                    _resize(fd, *size(rows, cols))
            if len(waiting) > MAX_WAITING:
                raise Bad("too much typed text")
        if fd in writable:
            with contextlib.suppress(BlockingIOError):
                del waiting[:os.write(fd, waiting[:4096])]


def _end(pid: int, fd: int) -> None:
    os.close(fd)  # the programs of the window get SIGHUP
    for sig, wait in ((signal.SIGHUP, 2.0), (signal.SIGKILL, 2.0)):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, sig)
        until = time.monotonic() + wait
        while time.monotonic() < until:
            try:
                if os.waitpid(pid, os.WNOHANG)[0]:
                    return
            except ChildProcessError:
                return
            time.sleep(0.05)


def serve(sock: socket.socket) -> None:
    import pty

    sock.settimeout(10)
    host, rows, cols = header(_header_line(sock))
    sock.settimeout(30)  # a console that stopped reading does not hold a terminal for ever
    pid, fd = pty.fork()
    if pid == 0:
        try:
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # Python ignores it, programs must not inherit that
            os.execve(LOGIN, [LOGIN, "-h", host], ENV)
        finally:
            os._exit(127)
    try:
        _resize(fd, rows, cols)
        _relay(sock, fd, pid)
    finally:
        _end(pid, fd)


def main() -> int:
    sock = socket.socket(fileno=os.dup(0))
    try:
        serve(sock)
    except (Bad, OSError) as exc:
        print(f"terminal closed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

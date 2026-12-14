#!/usr/bin/env python3
"""ProxyCommand helper: CONNECT through the runtime egress proxy (port 3130
tunnel) to host:port, then relay stdin/stdout. curl's telnet mode buffers
and never delivers the ssh banner; this does not.

usage: ssh -o ProxyCommand="python3 proxyconnect.py %h %p" ...
reads proxy address + auth from HTTPS_PROXY env; prints nothing.
"""
import base64
import os
import select
import socket
import sys
from urllib.parse import urlparse


def main() -> int:
    host, port = sys.argv[1], int(sys.argv[2])
    u = urlparse(os.environ["HTTPS_PROXY"])
    s = socket.create_connection((u.hostname, 3130), timeout=15)
    auth = base64.b64encode(f"{u.username}:{u.password}".encode()).decode()
    s.sendall(
        f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        f"Proxy-Authorization: Basic {auth}\r\n\r\n".encode()
    )
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(4096)
        if not chunk:
            return 1
        resp += chunk
    if b" 200 " not in resp.split(b"\r\n", 1)[0]:
        return 1
    leftover = resp.split(b"\r\n\r\n", 1)[1]
    if leftover:
        os.write(1, leftover)
    s.setblocking(False)
    stdin = sys.stdin.buffer.raw
    stdin_fd = stdin.fileno()
    os.set_blocking(stdin_fd, False)
    while True:
        r, _, _ = select.select([s, stdin_fd], [], [], 60)
        if not r:
            continue
        for fd in r:
            if fd is s:
                data = s.recv(65536)
                if not data:
                    return 0
                os.write(1, data)
            else:
                data = os.read(stdin_fd, 65536)
                if not data:
                    s.shutdown(socket.SHUT_WR)
                    continue
                s.sendall(data)


if __name__ == "__main__":
    sys.exit(main())

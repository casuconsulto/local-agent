#!/usr/bin/env python3
"""ProxyCommand helper: CONNECT through the runtime egress proxy (port 3130
tunnel) to host:port, then relay stdin/stdout. curl's telnet mode buffers
and never delivers the ssh banner; this does not.

usage: ssh -o ProxyCommand="python3 proxyconnect.py %h %p" ...
reads proxy address + auth from HTTPS_PROXY env; prints nothing.
"""
import base64
import os
import socket
import sys
import threading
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
    # relay with two blocking threads. the old select loop set the socket
    # nonblocking and then called sendall on it, which dies with
    # BlockingIOError under bulk transfer (scp of the install zip,
    # dec 15 2026) while interactive ssh never filled the send buffer.
    s.settimeout(None)

    def stdin_to_socket() -> None:
        try:
            while True:
                data = os.read(0, 65536)
                if not data:
                    break
                s.sendall(data)
        except OSError:
            pass
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=stdin_to_socket, daemon=True).start()
    try:
        while True:
            data = s.recv(65536)
            if not data:
                return 0
            os.write(1, data)
    except OSError:
        return 1


if __name__ == "__main__":
    sys.exit(main())

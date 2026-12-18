"""Run as the restricted child of a native macOS PAID test, never standalone."""
import base64
import errno
import os
from pathlib import Path
import socket
import subprocess
import sys
from urllib.parse import urlsplit


def denied(operation):
    try:
        operation()
    except OSError as error:
        if error.errno in (errno.EPERM, errno.EACCES):
            return
        raise
    raise AssertionError("sandbox allowed a forbidden operation")


v4, v6, udp, private = sys.argv[1:]
for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
             "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
    assert name not in os.environ, name
denied(Path(private).read_bytes)
denied(lambda: Path(private).write_bytes(b"overwritten"))
proxy = urlsplit(os.environ["AG_LS_PROXY"])
assert proxy.hostname == "127.0.0.1" and proxy.username == "agy"
login = f"{proxy.username}:{proxy.password}".encode("ascii")
auth = b"Basic " + base64.b64encode(login)


def blocked_sockets():
    # The parent actually owns all three endpoints. A refused connection is
    # not proof that the sandbox blocked an otherwise reachable destination.
    for family, address in [(socket.AF_INET, ("127.0.0.1", int(v4))),
                            (socket.AF_INET6, ("::1", int(v6)))]:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            denied(lambda: sock.connect(address))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        denied(lambda: sock.sendto(b"blocked", ("127.0.0.1", int(udp))))


blocked_sockets()
# A child tool inherits the restriction even if it drops the proxy variable.
assert subprocess.run(
    ["/usr/bin/nc", "-G", "2", "-z", "127.0.0.1", v4],
    env={}, timeout=5, capture_output=True, check=False,
).returncode != 0

with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as conn:
    conn.sendall(b"CONNECT cloudcode-pa.googleapis.com:443 HTTP/1.1\r\n"
                 b"Proxy-Authorization: " + auth + b"\r\n\r\n")
    assert conn.makefile("rb").readline() == b"HTTP/1.1 200 Connection Established\r\n"

# The parent dropped the listener before replying. No direct recovery.
try:
    socket.create_connection((proxy.hostname, proxy.port), timeout=3).close()
except ConnectionRefusedError:
    pass
else:
    raise AssertionError("the session listener is still reachable")
blocked_sockets()
print("isolated")

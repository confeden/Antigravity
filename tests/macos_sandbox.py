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


for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
             "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
    assert name not in os.environ, name
proxy = urlsplit(os.environ["AG_LS_PROXY"])
assert proxy.hostname == "127.0.0.1" and proxy.username == "agy"
login = f"{proxy.username}:{proxy.password}".encode("ascii")
auth = b"Basic " + base64.b64encode(login)


def status(target, credential):
    with socket.create_connection((proxy.hostname, proxy.port), timeout=4) as conn:
        conn.sendall(b"CONNECT " + target + b" HTTP/1.1\r\n"
                     b"Proxy-Authorization: " + credential + b"\r\n\r\n")
        return conn.makefile("rb").readline().split()[1]


if sys.argv[1:] == ["--no-device"]:
    # Real session handler in a disposable HOME. An authenticated, allowed
    # request still fails closed when the device identity goes away.
    gate = b"cloudcode-pa.googleapis.com:443"
    assert status(gate, b"Basic incorrect") == b"403"
    assert status(b"example.org:443", auth) == b"403"
    assert status(b"oauth2.googleapis.com:80", auth) == b"403"
    assert status(gate, auth) == b"502"
    sys.exit(23)

free_port, udp, udp6, private = sys.argv[1:]
denied(Path(private).read_bytes)
denied(lambda: Path(private).write_bytes(b"overwritten"))

# agy binds an embedded local TCP server on 127.0.0.1:0 even with --no-server.
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(3)
    local_port = srv.getsockname()[1]
    with socket.create_connection(("127.0.0.1", local_port), timeout=3) as cli:
        peer, _ = srv.accept()
        with peer:
            cli.sendall(b"ping")
            assert peer.recv(4) == b"ping"


def blocked_sockets():
    # External TCP, the local FREE relay port, and loopback UDP must stay blocked.
    for family, address in [(socket.AF_INET, ("192.0.2.1", 443)),
                            (socket.AF_INET6, ("2001:db8::1", 443)),
                            (socket.AF_INET, ("127.0.0.1", int(free_port)))]:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            denied(lambda: sock.connect(address))
    for family, address in [(socket.AF_INET, ("127.0.0.1", int(udp))),
                            (socket.AF_INET6, ("::1", int(udp6)))]:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            denied(lambda: sock.sendto(b"blocked", address))


blocked_sockets()
# A child tool inherits the restriction even if it drops the proxy variable.
for target in [("192.0.2.1", "443"), ("127.0.0.1", free_port)]:
    assert subprocess.run(
        ["/usr/bin/nc", "-G", "2", "-z", target[0], target[1]],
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

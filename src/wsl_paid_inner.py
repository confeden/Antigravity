#!/usr/bin/env python3
"""Inner-sandbox TCP-to-Unix-socket proxy for WSL Antigravity CLI in PAID mode."""

import os
import signal
import socket
import subprocess
import sys
import threading


def splice(src, dst, shutdown_dst_write=True):
    try:
        while True:
            data = src.recv(32768)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        if shutdown_dst_write:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def handle_client(tcp_sock, unix_path):
    unix_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        unix_sock.connect(unix_path)
    except OSError:
        try:
            tcp_sock.close()
        except OSError:
            pass
        unix_sock.close()
        return

    t = threading.Thread(target=splice, args=(tcp_sock, unix_sock, True), daemon=True)
    t.start()
    splice(unix_sock, tcp_sock, True)
    t.join(timeout=1.0)
    try:
        tcp_sock.close()
    except OSError:
        pass
    try:
        unix_sock.close()
    except OSError:
        pass


def main():
    if len(sys.argv) < 5 or sys.argv[4] != "--":
        print("Usage: wsl_paid_inner.py <unix_sock> <real_agy> <orig_agy> -- [args...]", file=sys.stderr)
        return 2

    unix_path = sys.argv[1]
    real_agy = sys.argv[2]
    orig_agy = sys.argv[3]
    agy_args = sys.argv[5:]

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(128)
    port = srv.getsockname()[1]

    stop = threading.Event()

    def accept_loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_client, args=(client, unix_path), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()

    proxy_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    for name in (
        "AG_LS_PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        env[name] = proxy_url
    for name in ("NO_PROXY", "no_proxy"):
        env[name] = "localhost,127.0.0.1,::1"

    proc = subprocess.Popen([orig_agy, *agy_args], executable=real_agy, env=env)

    def forward_term(_signum, _frame):
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, forward_term)

    try:
        rc = proc.wait()
    finally:
        stop.set()
        try:
            srv.close()
        except OSError:
            pass

    if rc < 0:
        return 128 + (-rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())

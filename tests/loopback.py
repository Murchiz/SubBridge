"""Loopback-only harness shared by the Windows/Linux HTTP tests and benchmarks."""
from contextlib import contextmanager
from http.client import HTTPConnection
import socket
import subprocess
import time


@contextmanager
def server(executable, source, ttl=0, *, target=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    def request(agent="v2ray"):
        conn = HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            conn.request("GET", "/", headers={"User-Agent": agent})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    command = [executable, "serve", source, str(port), str(ttl)]
    if target:
        command.append(target)
    with subprocess.Popen(command, stdin=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(0.05)
            yield proc, request
        finally:
            proc.stdin.close()
            try:
                if proc.wait(timeout=10) != 0:
                    raise RuntimeError(f"Server exited with status {proc.returncode}")
            except subprocess.TimeoutExpired:
                proc.kill()
                raise

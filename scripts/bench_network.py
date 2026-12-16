"""Measure the secure channel, the chat service and the tunnel on one computer.

Run from the repository root:  python scripts/bench_network.py
Everything goes through 127.0.0.1, so the numbers show the cost of our code and
leave out the network.
"""
import logging
import platform
import socket
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scs.keys.keystore import KeyStore  # noqa: E402
from scs.net import channel  # noqa: E402
from scs.net.client import SuiteClient  # noqa: E402
from scs.net.server import ChatServer, init_server  # noqa: E402
from scs.net.tunnel import TunnelClient, TunnelServer  # noqa: E402

PASSWORD = "benchmark password 1"
MB = 1024 * 1024


def timed(function, runs):
    """Return (median, slowest) in milliseconds."""
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        samples.append((time.perf_counter() - start) * 1000)
    return statistics.median(samples), max(samples)


def row(label, values, unit="ms"):
    print(f"{label:<44}{values[0]:>10.2f}{values[1]:>10.2f} {unit}")


def download(address, size):
    """Read `size` bytes from a TCP service and return MB/s."""
    start = time.perf_counter()
    with socket.create_connection(address) as sock:
        sock.sendall(b"go")
        left = size
        while left:
            left -= len(sock.recv(min(left, 65536)))
    return size / MB / (time.perf_counter() - start)


def serve_bytes(size):
    """A plain TCP service that answers every connection with `size` zero bytes."""
    listener = socket.create_server(("127.0.0.1", 0))
    data = bytes(size)

    def run():
        while True:
            try:
                sock, _ = listener.accept()
            except OSError:
                return
            with sock:
                sock.recv(2)
                sock.sendall(data)

    threading.Thread(target=run, daemon=True).start()
    return listener


def main():
    logging.disable(logging.CRITICAL)  # plain connections make the server log a warning
    print(f"Python {platform.python_version()}, {platform.system()}, {platform.processor() or platform.machine()}")
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        ca = init_server(folder / "server", PASSWORD)
        server = ChatServer(folder / "server", PASSWORD, port=0)
        server.start()
        alice, bob = SuiteClient(folder / "a", ca), SuiteClient(folder / "b", ca)
        for name, client in (("alice", alice), ("bob", bob)):
            client.connect(*server.address)
            client.register(name, PASSWORD)

        print(f"\n{'':<44}{'median':>10}{'slowest':>10}")

        def plain_connect():
            socket.create_connection(server.address).close()

        def secure_connect():
            with SuiteClient(folder / "a", ca) as client:
                client.connect(*server.address)

        row("TCP connection only (50 runs)", timed(plain_connect, 50))
        row("TCP connection and handshake (50 runs)", timed(secure_connect, 50))
        row("Password login (10 runs)", timed(lambda: alice.login("alice", PASSWORD), 10))
        row("Certificate login (10 runs)", timed(lambda: alice.login("alice", PASSWORD, True), 10))

        def one_message():
            alice.send_message("bob", "x" * 100)
            assert len(bob.fetch()) == 1

        row("100-character message, send to read (50)", timed(one_message, 50))
        file = folder / "file.bin"
        file.write_bytes(bytes(5 * MB))

        def one_file():
            alice.send_file("bob", file)
            assert len(bob.fetch()[0].body) == 5 * MB

        row("5 MB file, send to read (5)", timed(one_file, 5))

        sizes = []
        original = channel.send_frame
        channel.send_frame = lambda sock, data: (sizes.append(len(data)), original(sock, data))
        with SuiteClient(folder / "a", ca) as client:
            client.connect(*server.address)
            handshake = list(sizes)
        channel.send_frame = original
        print(f"\nHandshake messages: {handshake[:4]} bytes, total {sum(handshake[:4])}")

        store = KeyStore.open(folder / "server" / "server.keystore", PASSWORD)
        cert = (folder / "server" / "server.pem").read_bytes()
        size = 100 * MB
        service = serve_bytes(size)
        outer = TunnelServer(store.get("server"), cert, service.getsockname())
        inner = TunnelClient(ca.read_bytes(), "scs-server", outer.address)
        outer.start()
        inner.start()
        for label, address in (("direct", service.getsockname()), ("through the tunnel", inner.address)):
            speeds = [download(address, size) for _ in range(5)]
            print(f"100 MB download {label}: median {statistics.median(speeds):.0f} MB/s")
        for item in (inner, outer, server):
            item.stop()
        service.close()


if __name__ == "__main__":
    main()

"""Walks through the whole suite on one computer. Run: python scripts/demo.py"""
import logging
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scs.errors import AuthenticationError, SuiteError  # noqa: E402
from scs.net import channel  # noqa: E402
from scs.net.client import SuiteClient  # noqa: E402
from scs.net.server import ChatServer, init_server  # noqa: E402

PASSWORD = "demo password 1"
wire = []


def step(text):
    print(f"\n== {text}")


def record_traffic():
    """Keep a copy of every byte sent, like an attacker on the same network."""
    original = channel.send_frame

    def spy(sock, data):
        wire.append(data)
        original(sock, data)

    channel.send_frame = spy


def main():
    logging.disable(logging.CRITICAL)
    record_traffic()
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        step("Server setup: CA, RSA-3072 server key, certificate")
        started = time.perf_counter()
        ca = init_server(folder / "server", PASSWORD)
        print(f"done in {time.perf_counter() - started:.1f} s")
        server = ChatServer(folder / "server", PASSWORD, port=0)
        server.start()

        step("Alice and Bob register")
        alice = SuiteClient(folder / "alice", ca)
        bob = SuiteClient(folder / "bob", ca)
        for name, client in (("alice", alice), ("bob", bob)):
            client.connect(*server.address)
            client.register(name, PASSWORD)
        print("Alice sees Bob's fingerprint as", alice.fingerprint("bob"))
        print("Bob's own fingerprint is       ", bob.fingerprint("bob"))

        step("Alice sends a message")
        text = "Meet at the lab at 10"
        wire.clear()
        alice.send_message("bob", text)
        captured = b"".join(wire)
        print(f"captured {len(captured)} bytes on the network, starting {captured[4:36].hex()}...")
        print("message text visible on the network:", text.encode() in captured)
        (stored,) = (folder / "server/mail/bob").glob("*.bin")
        print("message text visible on the server: ", text.encode() in stored.read_bytes())
        print("Bob reads:", bob.fetch()[0].text)

        step("Attack 1: someone edits a stored message")
        alice.send_message("bob", "Transfer 100 EGP")
        (stored,) = (folder / "server/mail/bob").glob("*.bin")
        data = bytearray(stored.read_bytes())
        data[-1] ^= 1
        stored.write_bytes(data)
        print("Bob sees:", bob.fetch()[0].error)

        step("Attack 2: a fake server with its own CA")
        init_server(folder / "fake", PASSWORD, key_bits=2048)
        fake = ChatServer(folder / "fake", PASSWORD, port=0)
        fake.start()
        try:
            SuiteClient(folder / "alice", ca).connect(*fake.address)
            print("connected, this should not happen")
        except AuthenticationError as error:
            print("Alice's client refuses:", error)

        step("Attack 3: guessing Alice's password")
        with SuiteClient(folder / "alice", ca) as attacker:
            attacker.connect(*server.address)
            for attempt in range(1, 7):
                try:
                    attacker.login("alice", f"guess number {attempt}")
                except SuiteError as error:
                    print(f"attempt {attempt}: {error}")

        for client in (alice, bob):
            client.close()
        server.stop()
        fake.stop()
    print()


if __name__ == "__main__":
    main()

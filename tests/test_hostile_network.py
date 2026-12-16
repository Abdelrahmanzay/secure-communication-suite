"""A live server behind a proxy that plays the attacker, plus bad and busy clients."""
import os
import socket
import struct
import threading

import pytest

from conftest import PASSWORD, TEST_BITS
from scs.errors import SuiteError
from scs.net import channel
from scs.net.client import SuiteClient

TO_SERVER, TO_CLIENT = "to server", "to client"


class Proxy:
    """Relays frames between one client and the server.

    `attack(direction, number, frame)` returns the list of frames to pass on, so
    it can change, repeat or drop them. Without it the proxy is honest.
    """

    def __init__(self, server_address, attack=None):
        self._server_address = server_address
        self._attack = attack or (lambda direction, number, frame: [frame])
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.address = self._listener.getsockname()[:2]
        self.relayed = 0
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        client, _ = self._listener.accept()
        server = socket.create_connection(self._server_address)
        for source, target, direction in (
            (client, server, TO_SERVER),
            (server, client, TO_CLIENT),
        ):
            threading.Thread(
                target=self._relay, args=(source, target, direction), daemon=True
            ).start()

    def _relay(self, source, target, direction):
        number = 0
        try:
            while True:
                frame = channel.read_frame(source)
                for item in self._attack(direction, number, frame):
                    channel.send_frame(target, item)
                    self.relayed += 1
                number += 1
        except (OSError, SuiteError):
            for sock in (source, target):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self):
        self._listener.close()


@pytest.fixture
def through_proxy(server, new_client):
    """Register alice directly, then return a function that logs her in through a proxy."""
    alice = new_client("alice")
    proxies = []

    def run(attack=None):
        proxy = Proxy(server.address, attack)
        proxies.append(proxy)
        alice.connect(*proxy.address)
        alice.login("alice", PASSWORD)
        return alice, proxy

    yield run
    for proxy in proxies:
        proxy.close()


def flip_last_byte(frame):
    return frame[:-1] + bytes([frame[-1] ^ 1])


def test_honest_proxy_changes_nothing(through_proxy):
    """Control case: if this works, the failures below come from the attacks."""
    alice, proxy = through_proxy()
    alice.send_message("alice", "note to myself")
    assert alice.fetch()[0].text == "note to myself"
    assert proxy.relayed > 8


@pytest.mark.parametrize(
    "direction, number",
    [(TO_SERVER, 0), (TO_CLIENT, 0), (TO_SERVER, 1), (TO_CLIENT, 1), (TO_SERVER, 2), (TO_CLIENT, 2)],
    ids=["client hello", "server hello", "client hmac", "server hmac", "login", "login reply"],
)
def test_one_changed_bit_anywhere_is_noticed(through_proxy, direction, number):
    def attack(where, count, frame):
        return [flip_last_byte(frame) if (where, count) == (direction, number) else frame]

    with pytest.raises((SuiteError, OSError)):
        through_proxy(attack)


def test_repeated_frame_is_noticed(through_proxy):
    def attack(where, count, frame):
        return [frame, frame] if (where, count) == (TO_SERVER, 2) else [frame]

    with pytest.raises((SuiteError, OSError)):
        alice, _ = through_proxy(attack)
        alice.list_users()


@pytest.mark.parametrize(
    "data",
    [
        b"GET / HTTP/1.1\r\n\r\n",
        b"\xff" * 64,
        struct.pack(">I", 0),
        struct.pack(">I", 100) + os.urandom(100),
        b"",
    ],
    ids=["http", "huge length", "empty frame", "random hello", "nothing"],
)
def test_server_survives_garbage(server, new_client, data):
    with socket.create_connection(server.address) as sock:
        sock.sendall(data)
    assert new_client("alice").list_users() == ["alice"]


def test_many_clients_at_once(server, tmp_path, new_client):
    new_client("bob")
    names = [f"user{number}" for number in range(6)]
    errors = []

    def work(name):
        try:
            home = tmp_path / f"home_{name}"
            with SuiteClient(home, server.data / "ca.pem", key_bits=TEST_BITS) as client:
                client.connect(*server.address)
                client.register(name, PASSWORD)
                for number in range(5):
                    client.send_message("bob", f"{name} {number}")
        except Exception as error:  # a thread cannot fail the test by itself
            errors.append(error)

    threads = [threading.Thread(target=work, args=(name,)) for name in names]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert errors == []

    with SuiteClient(tmp_path / "home_bob", server.data / "ca.pem") as bob:
        bob.connect(*server.address)
        bob.login("bob", PASSWORD)
        messages = bob.fetch()
    assert {message.kind for message in messages} == {"text"}
    for name in names:
        # every message arrived once, and each sender's messages kept their order
        mine = [message.text for message in messages if message.sender == name]
        assert mine == [f"{name} {number}" for number in range(5)]

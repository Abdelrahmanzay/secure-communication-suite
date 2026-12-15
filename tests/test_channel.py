import socket
import threading

import pytest

from conftest import PASSWORD
from scs.auth import certificates
from scs.errors import AuthenticationError, ProtocolError
from scs.keys.keystore import KeyStore
from scs.net import channel as ch


@pytest.fixture
def identity(server_data):
    store = KeyStore.open(server_data / "server.keystore", PASSWORD)
    return store.get("server"), (server_data / "server.pem").read_bytes(), store


@pytest.fixture
def connect(server_data, identity):
    """Return a function that makes a connected (client, server) channel pair."""
    sockets = []

    def make(private=identity[0], cert=identity[1], name="scs-server"):
        left, right = socket.socketpair()
        sockets.extend([left, right])
        result = {}

        def serve():
            try:
                result["channel"] = ch.server_handshake(right, private, cert)
            except (OSError, ProtocolError) as error:
                result["error"] = error

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            client = ch.client_handshake(left, (server_data / "ca.pem").read_bytes(), name)
        except Exception:
            left.close()
            raise
        finally:
            thread.join(5)
        return client, result["channel"]

    yield make
    for sock in sockets:
        sock.close()


def test_messages_both_ways(connect):
    client, server = connect()
    client.send(b"hello")
    server.send_json({"a": 1})
    assert server.recv() == b"hello"
    assert client.recv_json() == {"a": 1}
    assert client.binding == server.binding
    assert client._send_key != client._recv_key


def test_every_connection_gets_new_keys(connect):
    first, second = connect()[0], connect()[0]
    assert first._send_key != second._send_key
    assert first.binding != second.binding


def test_wrong_server_name(connect):
    with pytest.raises(AuthenticationError):
        connect(name="another-server")


def test_stolen_certificate_without_the_key(connect, other_pair):
    with pytest.raises(AuthenticationError):
        connect(private=other_pair[0])


def test_user_certificate_cannot_act_as_server(connect, identity, server_data, other_pair):
    private, public = other_pair
    ca = (server_data / "ca.pem").read_bytes()
    cert = certificates.issue_certificate(
        identity[2].get("ca"), ca, "scs-server", public, role="user"
    )
    with pytest.raises(AuthenticationError):
        connect(private=private, cert=cert)


def _next_record(server):
    return ch.read_frame(server._sock)


def test_modified_record_is_rejected(connect):
    client, server = connect()
    client.send(b"pay 10")
    record = bytearray(_next_record(server))
    record[-1] ^= 1
    ch.send_frame(client._sock, bytes(record))
    with pytest.raises(ProtocolError):
        server.recv()


def test_replayed_record_is_rejected(connect):
    client, server = connect()
    client.send(b"pay 10")
    record = _next_record(server)
    ch.send_frame(client._sock, record)
    ch.send_frame(client._sock, record)
    assert server.recv() == b"pay 10"
    with pytest.raises(ProtocolError):
        server.recv()


def test_reordered_records_are_rejected(connect):
    client, server = connect()
    client.send(b"first")
    client.send(b"second")
    _next_record(server)
    with pytest.raises(ProtocolError):
        server.recv()


def test_reflected_record_is_rejected(connect):
    client, server = connect()
    client.send(b"hello")
    ch.send_frame(server._sock, _next_record(server))
    with pytest.raises(ProtocolError):
        client.recv()


def test_clean_close_differs_from_cut_connection(connect):
    client, server = connect()
    client.close()
    assert server.recv() is None
    client, server = connect()
    client._sock.close()
    with pytest.raises(ProtocolError):
        server.recv()


def test_huge_frame_is_refused_before_reading(connect):
    client, server = connect()
    client._sock.sendall(b"\xff\xff\xff\xff")
    with pytest.raises(ProtocolError):
        server.recv()

import base64
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import PASSWORD, REAL_SCRYPT_N
from scs.crypto import block_cipher, public_key
from scs.errors import AccountLockedError, AuthenticationError, KeyStoreError, SuiteError
from scs.keys.keystore import KeyStore
from scs.net import channel, envelope
from scs.net.client import SuiteClient
from scs.net.envelope import Message
from scs.net.tunnel import TunnelClient, TunnelServer


def test_text_and_file(new_client, tmp_path):
    alice, bob = new_client("alice"), new_client("bob")
    source = tmp_path / "photo.bin"
    source.write_bytes(bytes(range(256)) * 400)
    alice.send_message("bob", "hello bob, مرحبا")
    alice.send_file("bob", source)
    text, file = bob.fetch()
    assert (text.sender, text.text) == ("alice", "hello bob, مرحبا")
    saved = bob.save_file(file, tmp_path / "in")
    assert saved.read_bytes() == source.read_bytes()
    assert bob.save_file(file, tmp_path / "in").name == "photo (1).bin"
    assert bob.fetch() == []


def test_server_stores_only_ciphertext(server, new_client):
    alice = new_client("alice")
    new_client("bob")
    alice.send_message("bob", "the secret plan")
    (stored,) = (server.data / "mail" / "bob").glob("*.bin")
    assert b"secret plan" not in stored.read_bytes()


def test_nothing_readable_on_the_wire(new_client, monkeypatch):
    sent = []
    original = channel.send_frame
    monkeypatch.setattr(
        channel, "send_frame", lambda sock, data: (sent.append(data), original(sock, data))
    )
    alice = new_client("alice")
    new_client("bob")
    alice.send_message("bob", "the secret plan")
    traffic = b"".join(sent)
    assert sent
    for word in (b"secret plan", PASSWORD.encode(), b"register"):
        assert word not in traffic


def test_tampered_mail_is_reported(server, new_client):
    alice, bob = new_client("alice"), new_client("bob")
    alice.send_message("bob", "pay 10")
    (stored,) = (server.data / "mail" / "bob").glob("*.bin")
    data = bytearray(stored.read_bytes())
    data[-1] ^= 1
    stored.write_bytes(data)
    (message,) = bob.fetch()
    assert message.kind == "rejected"


def test_forged_sender_is_reported(new_client):
    """Mallory writes 'from alice' but can only sign with her own key."""
    new_client("alice")
    mallory, bob = new_client("mallory"), new_client("bob")
    forged = envelope.pack(
        Message("alice", "bob", "text", b"send money"),
        mallory._private,
        mallory.contact_key("bob"),
    )
    mallory._request("send", to="bob", body=base64.b64encode(forged).decode())
    (message,) = bob.fetch()
    assert (message.kind, message.error) == ("rejected", "signature does not match the sender")


def test_message_replayed_by_the_server(server, new_client):
    alice, bob = new_client("alice"), new_client("bob")
    alice.send_message("bob", "pay 10")
    (stored,) = (server.data / "mail" / "bob").glob("*.bin")
    copy = stored.read_bytes()
    assert bob.fetch()[0].text == "pay 10"
    stored.write_bytes(copy)
    assert bob.fetch()[0].error == "message was replayed"


def test_changed_contact_key_is_refused(new_client, tmp_path):
    alice = new_client("alice")
    new_client("bob")
    alice.fingerprint("bob")
    path = alice.home / "alice.contacts.json"
    path.write_text(json.dumps({"bob": "0000"}))
    with pytest.raises(AuthenticationError):
        alice.send_message("bob", "hi")


@pytest.mark.parametrize("use_certificate", [False, True])
def test_log_in_again(new_client, server, use_certificate):
    alice = new_client("alice")
    alice.connect(*server.address)
    with pytest.raises(AuthenticationError):
        alice.list_users()
    alice.login("alice", PASSWORD, use_certificate)
    assert alice.list_users() == ["alice"]


def test_wrong_password_then_lockout(new_client):
    new_client("alice")
    attacker = new_client("alice", register=False)
    for _ in range(5):
        with pytest.raises(AuthenticationError):
            attacker.login("alice", "wrong password")
    with pytest.raises(AccountLockedError):
        attacker.login("alice", PASSWORD)


def test_certificate_login_needs_the_private_key(new_client, other_pair):
    new_client("alice")
    mallory = new_client("mallory")
    proof = mallory._sign_binding(b"scs certificate login v1", "alice", mallory._private)
    with pytest.raises(AuthenticationError):
        mallory._request("login_certificate", username="alice", proof=proof)


def test_bad_requests_do_not_break_the_session(new_client):
    alice = new_client("alice")
    for fields in (
        {"op": "nonsense"},
        {"op": "send"},
        {"op": "send", "to": "../../etc", "body": ""},
        {"op": "certificate", "username": ["x"]},
        {"op": "ack", "id": "../../users"},
    ):
        with pytest.raises(SuiteError):
            alice._request(**fields)
    assert alice.list_users() == ["alice"]


def test_received_file_name_cannot_leave_the_folder(tmp_path):
    for name in ("../../evil.txt", "..\\..\\evil.txt", "/tmp/evil.txt"):
        message = Message("a", "b", "file", b"x", name)
        assert SuiteClient.save_file(message, tmp_path / "in").parent == tmp_path / "in"


def test_server_restart_keeps_accounts_and_mail(server, new_client, tmp_path):
    from scs.net.server import ChatServer

    alice = new_client("alice")
    bob = new_client("bob")
    alice.send_message("bob", "still here?")
    server.stop()
    again = ChatServer(server.data, PASSWORD, port=0)
    again.start()
    bob.connect(*again.address)
    bob.login("bob", PASSWORD)
    assert bob.fetch()[0].text == "still here?"
    again.stop()


def test_tunnel_protects_a_web_server(server_data, monkeypatch):
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"private page " * 10_000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    frames = []
    original = channel.send_frame
    monkeypatch.setattr(
        channel, "send_frame", lambda sock, data: (frames.append(data), original(sock, data))
    )
    web = HTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    store = KeyStore.open(server_data / "server.keystore", PASSWORD)
    outer = TunnelServer(
        store.get("server"), (server_data / "server.pem").read_bytes(), web.server_address
    )
    inner = TunnelClient((server_data / "ca.pem").read_bytes(), "scs-server", outer.address)
    outer.start()
    inner.start()
    try:
        url = "http://{}:{}/".format(*inner.address)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(3):
            assert opener.open(url, timeout=10).read() == b"private page " * 10_000
    finally:
        inner.stop()
        outer.stop()
        web.shutdown()
    assert b"private page" not in b"".join(frames)


def test_registering_needs_the_private_key(new_client, other_pair):
    client = new_client("eve", register=False)
    with pytest.raises(AuthenticationError):
        client._request(
            "register",
            username="eve",
            password=PASSWORD,
            public_key=other_pair[1].decode(),
            proof=base64.b64encode(b"x" * 256).decode(),
        )


def test_fingerprints_match_on_both_sides(new_client):
    alice, bob = new_client("alice"), new_client("bob")
    assert alice.fingerprint("bob") == bob.fingerprint("bob")
    assert public_key.fingerprint(alice.contact_key("bob")) == bob.fingerprint("bob")


def test_shared_key_opens_the_senders_file(new_client, tmp_path):
    """Alice encrypts a file, shares the key, and Bob opens the file with it."""
    alice, bob, mallory = new_client("alice"), new_client("bob"), new_client("mallory")
    alice_store = KeyStore.create(tmp_path / "alice.keystore", "passphrase a")
    bob_store = KeyStore.create(tmp_path / "bob.keystore", "passphrase b")
    alice_store.generate_aes("project")
    (tmp_path / "plain").write_bytes(b"shared work")
    block_cipher.encrypt_file(alice_store.get("project"), tmp_path / "plain", tmp_path / "secret")

    alice.share_key("bob", alice_store, "project")
    (message,) = bob.fetch()
    assert (message.sender, message.filename) == ("alice", "project.sealedkey")
    assert alice_store.get("project") not in message.body
    received = bob.save_file(message, tmp_path / "in")
    with pytest.raises(KeyStoreError):
        mallory.receive_key(received, bob_store, "stolen")
    bob.receive_key(received, bob_store, "from_alice")

    block_cipher.decrypt_file(bob_store.get("from_alice"), tmp_path / "secret", tmp_path / "opened")
    assert (tmp_path / "opened").read_bytes() == b"shared work"


def test_real_scrypt_cost():
    """The other tests run with a lower cost. The program must use the OWASP minimum."""
    assert min(REAL_SCRYPT_N.values()) >= 2**17

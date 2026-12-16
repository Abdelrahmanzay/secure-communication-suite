"""Client side of the chat service, used by the command line and the GUI.

Owner: Abdelrahman Zayed
"""
import base64
import json
import socket
import time
import uuid
from pathlib import Path

from scs import errors
from scs.auth import certificates
from scs.crypto import public_key
from scs.errors import AuthenticationError, IntegrityError, ProtocolError, SuiteError
from scs.keys.keystore import KeyStore
from scs.net import envelope
from scs.net.channel import client_handshake
from scs.net.envelope import Message
from scs.net.server import DEFAULT_PORT, LOGIN_LABEL, REGISTER_LABEL, SERVER_NAME

MAX_FILE = 10 * 1024 * 1024
KEY_SUFFIX = ".sealedkey"  # file name ending of a shared key


class SuiteClient:
    """One user on one computer.

    `home` holds the user's key store, certificate and known contacts.
    `ca_cert` is the path of the CA certificate (ca.pem) received from whoever
    runs the server. It must come through a channel you trust.
    """

    def __init__(self, home, ca_cert, server_name: str = SERVER_NAME, key_bits: int = 3072):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.username: str | None = None
        self._ca_cert = Path(ca_cert).read_bytes()
        self._server_name = server_name
        self._key_bits = key_bits
        self._channel = None
        self._private: bytes | None = None

    # connection

    def connect(self, host: str = "127.0.0.1", port: int = DEFAULT_PORT) -> None:
        """Open the secure channel. Raises AuthenticationError for a fake server."""
        self.close()
        sock = socket.create_connection((host, port), timeout=10)
        try:
            self._channel = client_handshake(sock, self._ca_cert, self._server_name)
        except BaseException:
            sock.close()
            raise

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
        self._channel = None
        self._private = None
        self.username = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def _request(self, op: str, **fields) -> dict:
        if self._channel is None:
            raise ProtocolError("not connected")
        self._channel.send_json({"op": op, **fields})
        reply = self._channel.recv_json()
        if reply is None:
            raise ProtocolError("server closed the connection")
        if not reply.get("ok"):
            kind = getattr(errors, str(reply.get("type")), SuiteError)
            raise kind(reply.get("error", "request failed"))
        return reply

    # accounts

    def register(self, username: str, password: str) -> None:
        """Create a key pair and an account, then stay logged in.

        The password also protects the key store on this computer.
        """
        path = self._keystore_path(username)
        if path.exists():
            raise SuiteError(f"{username} already has keys in {self.home}")
        private, public = public_key.generate_keypair(self._key_bits)
        proof = self._sign_binding(REGISTER_LABEL, username, private)
        reply = self._request(
            "register", username=username, password=password, public_key=public.decode(), proof=proof
        )
        cert = reply["certificate"].encode()
        issued = certificates.verify_certificate(cert, self._ca_cert, username, "user")
        if public_key.fingerprint(issued) != public_key.fingerprint(public):
            raise AuthenticationError("the server issued a certificate for a different key")
        store = KeyStore.create(path, password)
        store.add("identity", "rsa", private, public)
        (self.home / f"{username}.pem").write_bytes(cert)
        self.username, self._private = username, private

    def login(self, username: str, password: str, use_certificate: bool = False) -> None:
        """Log in with the password, or prove ownership of the certificate's key.

        With use_certificate the password only unlocks the local key store and is
        not sent to the server.
        """
        private = None
        if use_certificate:
            private = self._open_identity(username, password)
            proof = self._sign_binding(LOGIN_LABEL, username, private)
            self._request("login_certificate", username=username, proof=proof)
        else:
            self._request("login", username=username, password=password)
            private = self._open_identity(username, password)
        self.username, self._private = username, private

    def _keystore_path(self, username: str) -> Path:
        # Path(...).name drops any folder part a caller might pass in
        return self.home / f"{Path(username).name}.keystore"

    def _open_identity(self, username: str, password: str) -> bytes:
        path = self._keystore_path(username)
        if not path.exists():
            raise SuiteError(f"no keys for {username} in {self.home}")
        return KeyStore.open(path, password).get("identity")

    def _sign_binding(self, label: bytes, username: str, private: bytes) -> str:
        if self._channel is None:
            raise ProtocolError("not connected")
        signature = public_key.sign(private, label + self._channel.binding + username.encode())
        return base64.b64encode(signature).decode()

    # contacts

    def list_users(self) -> list[str]:
        return self._request("users")["users"]

    def contact_key(self, username: str) -> bytes:
        """Return a user's public key after checking their certificate.

        The fingerprint is remembered the first time. If it changes later, the
        key is refused, because the server may be handing out a fake one.
        """
        cert = self._request("certificate", username=username)["certificate"].encode()
        key = certificates.verify_certificate(cert, self._ca_cert, username, "user")
        fingerprint = public_key.fingerprint(key)
        path = self.home / f"{self.username}.contacts.json"
        known = json.loads(path.read_text()) if path.exists() else {}
        if known.setdefault(username, fingerprint) != fingerprint:
            raise AuthenticationError(f"the key of {username} changed, check it with them first")
        path.write_text(json.dumps(known, indent=2))
        return key

    def fingerprint(self, username: str) -> str:
        return public_key.fingerprint(self.contact_key(username))

    # messages

    def send_message(self, to: str, text: str) -> None:
        self._send(to, "text", text.encode())

    def send_file(self, to: str, path) -> None:
        path = Path(path)
        if path.stat().st_size > MAX_FILE:
            raise SuiteError(f"files are limited to {MAX_FILE // (1024 * 1024)} MB")
        self._send(to, "file", path.read_bytes(), path.name)

    def share_key(self, to: str, store: KeyStore, name: str) -> None:
        """Send an AES key from a key store to another user.

        The key is sealed with the recipient's public key and travels inside a
        normal signed message, so the recipient also knows who shared it.
        """
        self._send(to, "file", store.export_key(name, self.contact_key(to)), name + KEY_SUFFIX)

    def receive_key(self, path, store: KeyStore, name: str) -> None:
        """Open a key file made by share_key() and save the key in a key store."""
        if self._private is None:
            raise AuthenticationError("log in first")
        store.import_key(name, Path(path).read_bytes(), self._private)

    def _send(self, to: str, kind: str, body: bytes, filename: str = "") -> None:
        if self._private is None:
            raise AuthenticationError("log in first")
        message = Message(
            self.username, to, kind, body, filename, time.time(), uuid.uuid4().hex
        )
        sealed = envelope.pack(message, self._private, self.contact_key(to))
        self._request("send", to=to, body=base64.b64encode(sealed).decode())

    def fetch(self) -> list[Message]:
        """Download waiting messages, oldest first.

        A message that fails a check comes back with kind 'rejected' and the
        reason in `error`, so the user can see that something was blocked.
        """
        if self._private is None:
            raise AuthenticationError("log in first")
        seen_path = self.home / f"{self.username}.seen.json"
        seen = json.loads(seen_path.read_text()) if seen_path.exists() else []
        messages = []
        while (reply := self._request("next"))["id"] is not None:
            try:
                sealed = base64.b64decode(reply["body"])
                message = envelope.unpack(sealed, self.username, self._private, self.contact_key)
                if message.message_id in seen:
                    raise IntegrityError("message was replayed")
                seen.append(message.message_id)
                seen_path.write_text(json.dumps(seen))
            except (ProtocolError, OSError):
                raise
            except SuiteError as error:
                message = Message("?", self.username, "rejected", b"", error=str(error))
            messages.append(message)
            self._request("ack", id=reply["id"])
        return messages

    @staticmethod
    def save_file(message: Message, folder) -> Path:
        """Save a received file without overwriting anything and return its path."""
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        # the sender picks the name, so keep only the last part of the path
        name = message.filename.replace("\\", "/").rsplit("/", 1)[-1].replace("\0", "").lstrip(".")
        name = name or "file"
        target, number = folder / name, 1
        while target.exists():
            target = folder / f"{Path(name).stem} ({number}){Path(name).suffix}"
            number += 1
        target.write_bytes(message.body)
        return target

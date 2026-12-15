"""Chat server.  Owner: Abdelrahman Zayed

Keeps accounts, certificates and waiting messages. Messages are sealed by the
clients, so the server only ever holds ciphertext.
"""
import base64
import binascii
import logging
import re
import socket
import threading
import uuid
from pathlib import Path

from scs.auth import certificates
from scs.auth.passwords import UserDatabase
from scs.crypto import public_key
from scs.errors import AccountLockedError, AuthenticationError, ProtocolError, SuiteError
from scs.keys.keystore import KeyStore
from scs.net.channel import SecureChannel, server_handshake

DEFAULT_PORT = 9461
SERVER_NAME = "scs-server"
MAX_WAITING = 500
REGISTER_LABEL = b"scs register v1"
LOGIN_LABEL = b"scs certificate login v1"

_USERNAME = re.compile(r"[a-z0-9_]{3,24}")
_MESSAGE_ID = re.compile(r"\d{12}-[0-9a-f]{32}")

log = logging.getLogger("scs.server")


def init_server(data_dir, passphrase: str, name: str = SERVER_NAME, key_bits: int = 3072) -> Path:
    """Create the CA, the server key and its certificate. Return the CA certificate path."""
    data = Path(data_dir)
    if (data / "server.keystore").exists():
        raise SuiteError(f"{data} is already set up")
    (data / "certs").mkdir(parents=True, exist_ok=True)
    (data / "mail").mkdir(exist_ok=True)

    ca_private, ca_public = public_key.generate_keypair(key_bits)
    ca_cert = certificates.create_ca("SCS Root CA", ca_private)
    private, public = public_key.generate_keypair(key_bits)
    cert = certificates.issue_certificate(ca_private, ca_cert, name, public, role="server")

    store = KeyStore.create(data / "server.keystore", passphrase)
    store.add("ca", "rsa", ca_private, ca_public)
    store.add("server", "rsa", private, public)
    (data / "ca.pem").write_bytes(ca_cert)
    (data / "server.pem").write_bytes(cert)
    return data / "ca.pem"


class ChatServer:
    def __init__(self, data_dir, passphrase: str, host: str = "127.0.0.1", port: int = DEFAULT_PORT):
        self.data = Path(data_dir)
        if not (self.data / "server.keystore").exists():
            raise SuiteError(f"{self.data} is not set up, run server-init first")
        store = KeyStore.open(self.data / "server.keystore", passphrase)
        self._ca_private = store.get("ca")
        self._private = store.get("server")
        self._ca_cert = (self.data / "ca.pem").read_bytes()
        self._cert = (self.data / "server.pem").read_bytes()
        self._users = UserDatabase(self.data / "users.json")
        self._lock = threading.Lock()
        self._listener = socket.create_server((host, port))
        self.address = self._listener.getsockname()[:2]

    def serve_forever(self) -> None:
        log.info("listening on %s:%s", *self.address)
        while True:
            try:
                sock, peer = self._listener.accept()
            except OSError:
                return  # stop() closed the listener
            threading.Thread(target=self._serve_client, args=(sock, peer), daemon=True).start()

    def start(self) -> None:
        """Run in the background."""
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._listener.close()

    def _serve_client(self, sock, peer) -> None:
        try:
            channel = server_handshake(sock, self._private, self._cert)
        except (OSError, SuiteError) as error:
            log.warning("handshake with %s failed: %s", peer[0], error)
            sock.close()
            return
        try:
            Session(self, channel).run()
        except (OSError, ProtocolError) as error:
            log.info("connection from %s ended: %s", peer[0], error)
        finally:
            channel.close()


class Session:
    """One connected client."""

    def __init__(self, server: ChatServer, channel: SecureChannel):
        self.server = server
        self.channel = channel
        self.user: str | None = None

    def run(self) -> None:
        actions = {
            "register": self.register,
            "login": self.login,
            "login_certificate": self.login_certificate,
            "users": self.users,
            "certificate": self.certificate,
            "send": self.send,
            "next": self.next_message,
            "ack": self.ack,
        }
        while (request := self.channel.recv_json()) is not None:
            try:
                action = actions.get(request.get("op"))
                if action is None:
                    raise ProtocolError("unknown operation")
                reply = {"ok": True, **action(request)}
            except (SuiteError, ValueError) as error:
                reply = {"ok": False, "error": str(error), "type": type(error).__name__}
            except (KeyError, TypeError, AttributeError):
                reply = {"ok": False, "error": "bad request", "type": "ProtocolError"}
            self.channel.send_json(reply)

    # accounts

    def register(self, request) -> dict:
        username = _username(request["username"])
        public_pem = request["public_key"].encode()
        proof = _decode(request["proof"])
        signed = REGISTER_LABEL + self.channel.binding + username.encode()
        if not public_key.verify(public_pem, signed, proof):
            raise AuthenticationError("the client does not own this key")
        with self.server._lock:
            self.server._users.register(username, request["password"])
            cert = certificates.issue_certificate(
                self.server._ca_private, self.server._ca_cert, username, public_pem, role="user"
            )
            self._cert_path(username).write_bytes(cert)
            (self.server.data / "mail" / username).mkdir(exist_ok=True)
        log.info("registered %s", username)
        self.user = username
        return {"certificate": cert.decode()}

    def login(self, request) -> dict:
        username = _username(request["username"])
        with self.server._lock:
            try:
                valid = self.server._users.verify(username, request["password"])
            except AccountLockedError:
                log.warning("login for locked account %s", username)
                raise
        if not valid:
            log.warning("failed login for %s", username)
            raise AuthenticationError("wrong username or password")
        self.user = username
        return {}

    def login_certificate(self, request) -> dict:
        """The client signs this connection's binding with the key in its certificate."""
        username = _username(request["username"])
        proof = _decode(request["proof"])
        path = self._cert_path(username)
        signed = LOGIN_LABEL + self.channel.binding + username.encode()
        if not path.exists() or not public_key.verify(self._public_key(path, username), signed, proof):
            raise AuthenticationError("certificate login failed")
        self.user = username
        return {}

    # messages

    def users(self, _request) -> dict:
        self._require_login()
        return {"users": sorted(path.stem for path in (self.server.data / "certs").glob("*.pem"))}

    def certificate(self, request) -> dict:
        self._require_login()
        return {"certificate": self._existing_user(request["username"]).read_text()}

    def send(self, request) -> dict:
        self._require_login()
        path = self._existing_user(request["to"])
        body = _decode(request["body"])
        box = self.server.data / "mail" / path.stem
        with self.server._lock:
            waiting = sorted(box.glob("*.bin"))
            if len(waiting) >= MAX_WAITING:
                raise SuiteError("the recipient's mailbox is full")
            number = int(waiting[-1].name[:12]) + 1 if waiting else 1
            (box / f"{number:012d}-{uuid.uuid4().hex}.bin").write_bytes(body)
        return {}

    def next_message(self, _request) -> dict:
        self._require_login()
        waiting = sorted((self.server.data / "mail" / self.user).glob("*.bin"))
        if not waiting:
            return {"id": None}
        return {"id": waiting[0].stem, "body": base64.b64encode(waiting[0].read_bytes()).decode()}

    def ack(self, request) -> dict:
        self._require_login()
        if not _MESSAGE_ID.fullmatch(request["id"]):
            raise ProtocolError("bad message id")
        (self.server.data / "mail" / self.user / f"{request['id']}.bin").unlink(missing_ok=True)
        return {}

    # helpers

    def _require_login(self) -> None:
        if self.user is None:
            raise AuthenticationError("log in first")

    def _cert_path(self, username: str) -> Path:
        return self.server.data / "certs" / f"{username}.pem"

    def _existing_user(self, username) -> Path:
        path = self._cert_path(_username(username))
        if not path.exists():
            raise SuiteError(f"no user called {username}")
        return path

    def _public_key(self, path: Path, username: str) -> bytes:
        return certificates.verify_certificate(
            path.read_bytes(), self.server._ca_cert, expected_name=username, expected_role="user"
        )


def _username(value) -> str:
    if not isinstance(value, str) or not _USERNAME.fullmatch(value):
        raise ValueError("usernames are 3 to 24 characters: a-z, 0-9 and _")
    return value


def _decode(value) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, TypeError) as error:
        raise ProtocolError("bad base64") from error

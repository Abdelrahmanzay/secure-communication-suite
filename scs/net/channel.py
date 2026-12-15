"""Secure channel over TCP.  Owner: Abdelrahman Zayed

The handshake is a small version of what TLS 1.3 does:

    client -> server   random, ephemeral X25519 public key
    server -> client   random, ephemeral X25519 public key, certificate, signature
    client -> server   finished (HMAC)
    server -> client   finished (HMAC)

The server signs the hash of everything exchanged so far, so an attacker in the
middle cannot swap the ephemeral keys. Session keys come from X25519 and are
thrown away afterwards: stealing the server's RSA key later does not decrypt old
traffic. After the handshake every record is AES-GCM encrypted with its direction
and sequence number as AAD, so replayed, dropped or reordered records are rejected.
"""
import json
import os
import socket
import struct
import threading

from scs.auth import certificates
from scs.crypto import block_cipher, hashing, public_key
from scs.errors import AuthenticationError, DecryptionError, ProtocolError

MAX_FRAME = 16 * 1024 * 1024
HANDSHAKE_TIMEOUT = 15
SIGN_LABEL = b"scs server handshake v1"

_DATA = b"\x00"
_CLOSE = b"\x01"


def _read_exact(sock, count: int) -> bytes:
    parts = []
    while count:
        part = sock.recv(min(count, 65536))
        if not part:
            raise ProtocolError("connection dropped")
        parts.append(part)
        count -= len(part)
    return b"".join(parts)


def send_frame(sock, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise ProtocolError("message too large")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def read_frame(sock, limit: int = MAX_FRAME) -> bytes:
    (length,) = struct.unpack(">I", _read_exact(sock, 4))
    if length > limit:
        raise ProtocolError("message too large")
    return _read_exact(sock, length)


class SecureChannel:
    """Encrypted, authenticated, ordered messages. Built by the handshake functions."""

    def __init__(self, sock, send_key, recv_key, send_label, recv_label, binding):
        self._sock = sock
        self._send_key = send_key
        self._recv_key = recv_key
        self._send_label = send_label
        self._recv_label = recv_label
        self._send_seq = 0
        self._recv_seq = 0
        self._send_lock = threading.Lock()
        #: Hash of the handshake, unique per connection. Signatures over it
        #: cannot be reused on another connection.
        self.binding = binding

    def _send_record(self, kind: bytes, data: bytes) -> None:
        with self._send_lock:
            aad = self._send_label + struct.pack(">Q", self._send_seq)
            send_frame(self._sock, block_cipher.encrypt(self._send_key, kind + data, aad))
            self._send_seq += 1

    def send(self, data: bytes) -> None:
        self._send_record(_DATA, data)

    def recv(self) -> bytes | None:
        """Return the next message, or None when the other side closed properly."""
        aad = self._recv_label + struct.pack(">Q", self._recv_seq)
        try:
            record = block_cipher.decrypt(self._recv_key, read_frame(self._sock), aad)
        except DecryptionError as error:
            raise ProtocolError("record was modified, replayed or out of order") from error
        self._recv_seq += 1
        if record[:1] == _CLOSE:
            return None
        return record[1:]

    def send_json(self, value) -> None:
        self.send(json.dumps(value).encode())

    def recv_json(self):
        data = self.recv()
        if data is None:
            return None
        try:
            return json.loads(data)
        except ValueError as error:
            raise ProtocolError("expected JSON") from error

    def finish_sending(self) -> None:
        """Tell the other side that nothing more is coming."""
        self._send_record(_CLOSE, b"")

    def close(self) -> None:
        try:
            self.finish_sending()
        except (OSError, ProtocolError):
            pass
        self.abort()

    def abort(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def _pack(*fields: bytes) -> bytes:
    return b"".join(struct.pack(">H", len(field)) + field for field in fields)


def _unpack(data: bytes, count: int) -> list[bytes]:
    fields = []
    for _ in range(count):
        if len(data) < 2:
            raise ProtocolError("bad handshake message")
        (length,) = struct.unpack(">H", data[:2])
        if len(data) < 2 + length:
            raise ProtocolError("bad handshake message")
        fields.append(data[2 : 2 + length])
        data = data[2 + length :]
    if data:
        raise ProtocolError("bad handshake message")
    return fields


def _session_keys(shared: bytes, transcript: bytes) -> list[bytes]:
    block = hashing.hkdf(shared, transcript, b"scs session keys v1", 128)
    return [block[i : i + 32] for i in range(0, 128, 32)]


def _check_finished(key: bytes, transcript: bytes, tag: bytes) -> None:
    if not hashing.verify_hmac(key, transcript, tag):
        raise ProtocolError("handshake check failed")


def _shared_secret(private: bytes, peer: bytes) -> bytes:
    try:
        return public_key.ecdh_shared(private, peer)
    except ValueError as error:
        raise ProtocolError("bad ephemeral key") from error


def client_handshake(sock, ca_cert_pem: bytes, server_name: str) -> SecureChannel:
    """Raises AuthenticationError if the server cannot prove it is `server_name`."""
    sock.settimeout(HANDSHAKE_TIMEOUT)
    private, public = public_key.ecdh_keypair()
    hello = _pack(os.urandom(32), public)
    send_frame(sock, hello)

    reply = read_frame(sock, 65536)
    server_random, server_public, cert_pem, signature = _unpack(reply, 4)
    server_key = certificates.verify_certificate(
        cert_pem, ca_cert_pem, expected_name=server_name, expected_role="server"
    )
    signed_part = hello + _pack(server_random, server_public, cert_pem)
    if not public_key.verify(server_key, SIGN_LABEL + hashing.sha256(signed_part), signature):
        raise AuthenticationError("server signature is not valid")

    transcript = hashing.sha256(hello + reply)
    c_key, s_key, c_fin, s_fin = _session_keys(_shared_secret(private, server_public), transcript)
    send_frame(sock, hashing.hmac_sha256(c_fin, transcript))
    _check_finished(s_fin, transcript, read_frame(sock, 64))
    sock.settimeout(None)
    return SecureChannel(sock, c_key, s_key, b"c2s", b"s2c", transcript)


def server_handshake(sock, private_pem: bytes, cert_pem: bytes) -> SecureChannel:
    sock.settimeout(HANDSHAKE_TIMEOUT)
    hello = read_frame(sock, 1024)
    _client_random, client_public = _unpack(hello, 2)

    private, public = public_key.ecdh_keypair()
    unsigned = _pack(os.urandom(32), public, cert_pem)
    signature = public_key.sign(private_pem, SIGN_LABEL + hashing.sha256(hello + unsigned))
    reply = unsigned + _pack(signature)
    send_frame(sock, reply)

    transcript = hashing.sha256(hello + reply)
    c_key, s_key, c_fin, s_fin = _session_keys(_shared_secret(private, client_public), transcript)
    _check_finished(c_fin, transcript, read_frame(sock, 64))
    send_frame(sock, hashing.hmac_sha256(s_fin, transcript))
    sock.settimeout(None)
    return SecureChannel(sock, s_key, c_key, b"s2c", b"c2s", transcript)

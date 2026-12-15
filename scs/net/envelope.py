"""End-to-end protection for one message.  Owner: Abdelrahman Zayed

The sender signs header + body with their RSA key, then seals everything for the
recipient. The chat server stores and forwards the result without being able to
read it or change it.

Plain layout: signature length (2) | signature | header length (4) | JSON header | body
"""
import json
import struct
import time
import uuid
from dataclasses import dataclass

from scs.crypto import hashing, public_key
from scs.errors import IntegrityError

_LABEL = b"scs message v1"


@dataclass
class Message:
    sender: str
    recipient: str
    kind: str  # 'text', 'file' or 'rejected'
    body: bytes
    filename: str = ""
    sent_at: float = 0.0
    message_id: str = ""
    error: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def pack(message: Message, sender_private: bytes, recipient_public: bytes) -> bytes:
    header = json.dumps(
        {
            "from": message.sender,
            "to": message.recipient,
            "kind": message.kind,
            "filename": message.filename,
            "time": message.sent_at or time.time(),
            "id": message.message_id or uuid.uuid4().hex,
            "sha256": hashing.sha256(message.body).hex(),
        }
    ).encode()
    content = struct.pack(">I", len(header)) + header + message.body
    signature = public_key.sign(sender_private, _LABEL + content)
    plain = struct.pack(">H", len(signature)) + signature + content
    return public_key.seal(recipient_public, plain)


def unpack(sealed: bytes, recipient: str, recipient_private: bytes, find_public_key) -> Message:
    """Open, verify and return a message.

    `find_public_key(username)` returns the sender's public key. Raises
    DecryptionError or IntegrityError if the message cannot be trusted.
    """
    plain = public_key.open_sealed(recipient_private, sealed)
    try:
        (sig_len,) = struct.unpack(">H", plain[:2])
        signature, content = plain[2 : 2 + sig_len], plain[2 + sig_len :]
        (header_len,) = struct.unpack(">I", content[:4])
        header = json.loads(content[4 : 4 + header_len])
        body = content[4 + header_len :]
        message = Message(
            sender=str(header["from"]),
            recipient=str(header["to"]),
            kind=str(header["kind"]),
            body=body,
            filename=str(header["filename"]),
            sent_at=float(header["time"]),
            message_id=str(header["id"]),
        )
        digest = header["sha256"]
    except (ValueError, KeyError, TypeError, struct.error) as error:
        raise IntegrityError("message has a bad format") from error

    if not public_key.verify(find_public_key(message.sender), _LABEL + content, signature):
        raise IntegrityError("signature does not match the sender")
    if message.recipient != recipient:
        raise IntegrityError("message was written for someone else")
    if hashing.sha256(body).hex() != digest:
        raise IntegrityError("SHA-256 does not match")
    return message

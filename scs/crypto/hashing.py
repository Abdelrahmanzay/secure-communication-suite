"""Hashing module: SHA-256, HMAC and key derivation.  Owner: Jana Wael"""


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest."""
    raise NotImplementedError


def sha256_file(path) -> str:
    """Return the SHA-256 of a file as lowercase hex, reading it in chunks."""
    raise NotImplementedError


def verify_file(path, expected_hex: str) -> bool:
    """Compare a file with a published hash, in constant time, ignoring letter case."""
    raise NotImplementedError


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag."""
    raise NotImplementedError


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check a tag in constant time."""
    raise NotImplementedError


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869). Turns a shared secret into `length` bytes of key."""
    raise NotImplementedError

"""Hashing module: SHA-256, HMAC and key derivation.  Owner: Jana Wael"""
import hashlib
import hmac

# Read files in 64 KiB pieces so a large file never has to fit in memory.
CHUNK_SIZE = 64 * 1024


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_file(path) -> str:
    """Return the SHA-256 of a file as lowercase hex, reading it in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        # Feeding the hash piece by piece gives the same result as hashing
        # the whole file at once, because SHA-256 processes data in order.
        while chunk := file.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path, expected_hex: str) -> bool:
    """Compare a file with a published hash, in constant time, ignoring letter case."""
    actual = sha256_file(path).encode()
    # hexdigest() is lowercase, so lower the published value too. strip()
    # drops spaces or a newline copied along with the hash.
    expected = expected_hex.strip().lower().encode()
    # compare_digest takes the same time wherever the first difference is,
    # so timing does not tell an attacker how many characters were right.
    return hmac.compare_digest(actual, expected)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 tag."""
    # The standard library implements RFC 2104:
    # H((K xor opad) || H((K xor ipad) || data)).
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Check a tag in constant time."""
    # Recompute the tag and compare; never use == on secrets (timing leak).
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869). Turns a shared secret into `length` bytes of key."""
    raise NotImplementedError

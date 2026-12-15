"""Public key module: RSA-3072 and X25519.  Owner: Hassan Hazem

RSA keys are passed around as PEM bytes. The private PEM is not encrypted here;
the key store is responsible for protecting it on disk.
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from scs.crypto import block_cipher
from scs.errors import DecryptionError

DEFAULT_BITS = 3072


def generate_keypair(bits: int = DEFAULT_BITS) -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem). Raise ValueError below 2048 bits."""
    if bits < 2048:
        raise ValueError("RSA keys must be at least 2048 bits")
    key = RSA.generate(bits)
    return key.export_key(pkcs=8), key.public_key().export_key()


def encrypt(public_pem: bytes, data: bytes) -> bytes:
    """RSA-OAEP with SHA-256. Only for short data such as an AES key."""
    key = RSA.import_key(public_pem)
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(data)


def decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Reverse encrypt(). Raises DecryptionError on any failure."""
    try:
        key = RSA.import_key(private_pem)
        return PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(ciphertext)
    except Exception:
        # Keep key parsing and OAEP failures indistinguishable to callers.
        raise DecryptionError("Decryption failed") from None


def sign(private_pem: bytes, data: bytes) -> bytes:
    """RSA-PSS signature over SHA-256(data)."""
    key = RSA.import_key(private_pem)
    return pss.new(key).sign(SHA256.new(data))


def verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """True only if the signature is valid. Never raises for a bad signature."""
    try:
        key = RSA.import_key(public_pem)
        pss.new(key).verify(SHA256.new(data), signature)
    except (ValueError, TypeError, IndexError, OverflowError):
        return False
    return True


def seal(public_pem: bytes, plaintext: bytes) -> bytes:
    """Hybrid encryption for data of any size.

    Pick a random AES key, encrypt the data with block_cipher.encrypt, and
    encrypt the AES key with RSA-OAEP.
    Layout: wrapped key length (2 bytes, big endian) | wrapped key | AES blob
    """
    key = block_cipher.generate_key()
    wrapped = encrypt(public_pem, key)
    blob = block_cipher.encrypt(key, plaintext)
    return len(wrapped).to_bytes(2, "big") + wrapped + blob


def open_sealed(private_pem: bytes, sealed: bytes) -> bytes:
    """Reverse seal(). Raises DecryptionError on any failure."""
    try:
        end = 2 + int.from_bytes(sealed[:2], "big")
        if end == 2 or end >= len(sealed):
            raise ValueError
        key = decrypt(private_pem, sealed[2:end])
        if len(key) != block_cipher.KEY_SIZE:
            raise ValueError
        return block_cipher.decrypt(key, sealed[end:])
    except Exception:
        raise DecryptionError("Decryption failed") from None


def fingerprint(public_pem: bytes) -> str:
    """SHA-256 of the DER public key as 'AB12 CD34 ...' (16 groups of 4 hex digits).

    Two users compare fingerprints by phone to check they have the right key.
    """
    der = RSA.import_key(public_pem).public_key().export_key(format="DER")
    return SHA256.new(der).digest().hex(" ", 2).upper()


def ecdh_keypair() -> tuple[bytes, bytes]:
    """Return a new X25519 (private, public) pair as raw 32-byte strings."""
    key = X25519PrivateKey.generate()
    return key.private_bytes_raw(), key.public_key().public_bytes_raw()


def ecdh_shared(private: bytes, peer_public: bytes) -> bytes:
    """Return the 32-byte X25519 shared secret. Raise ValueError for an invalid peer key."""
    if not isinstance(peer_public, bytes) or len(peer_public) != 32:
        raise ValueError("Invalid X25519 peer key")
    key = X25519PrivateKey.from_private_bytes(private)
    peer = X25519PublicKey.from_public_bytes(peer_public)
    # exchange rejects low-order points that produce an all-zero secret.
    return key.exchange(peer)

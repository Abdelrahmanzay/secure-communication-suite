"""Public key module: RSA-3072 and X25519.  Owner: Hassan Hazem

RSA keys are passed around as PEM bytes. The private PEM is not encrypted here;
the key store is responsible for protecting it on disk.
"""

DEFAULT_BITS = 3072


def generate_keypair(bits: int = DEFAULT_BITS) -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem). Raise ValueError below 2048 bits."""
    raise NotImplementedError


def encrypt(public_pem: bytes, data: bytes) -> bytes:
    """RSA-OAEP with SHA-256. Only for short data such as an AES key."""
    raise NotImplementedError


def decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Reverse encrypt(). Raises DecryptionError on any failure."""
    raise NotImplementedError


def sign(private_pem: bytes, data: bytes) -> bytes:
    """RSA-PSS signature over SHA-256(data)."""
    raise NotImplementedError


def verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """True only if the signature is valid. Never raises for a bad signature."""
    raise NotImplementedError


def seal(public_pem: bytes, plaintext: bytes) -> bytes:
    """Hybrid encryption for data of any size.

    Pick a random AES key, encrypt the data with block_cipher.encrypt, and
    encrypt the AES key with RSA-OAEP.
    Layout: wrapped key length (2 bytes, big endian) | wrapped key | AES blob
    """
    raise NotImplementedError


def open_sealed(private_pem: bytes, sealed: bytes) -> bytes:
    """Reverse seal(). Raises DecryptionError on any failure."""
    raise NotImplementedError


def fingerprint(public_pem: bytes) -> str:
    """SHA-256 of the DER public key as 'AB12 CD34 ...' (16 groups of 4 hex digits).

    Two users compare fingerprints by phone to check they have the right key.
    """
    raise NotImplementedError


def ecdh_keypair() -> tuple[bytes, bytes]:
    """Return a new X25519 (private, public) pair as raw 32-byte strings."""
    raise NotImplementedError


def ecdh_shared(private: bytes, peer_public: bytes) -> bytes:
    """Return the 32-byte X25519 shared secret. Raise ValueError for an invalid peer key."""
    raise NotImplementedError

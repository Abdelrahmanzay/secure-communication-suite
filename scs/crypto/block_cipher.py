"""Block cipher module: AES-256 in GCM mode.  Owner: Ahmed ElSayed

Blob layout returned by encrypt():  nonce (12 bytes) | tag (16 bytes) | ciphertext
"""
import threading

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024


def generate_key() -> bytes:
    """Return a random 32-byte AES key from the OS random generator."""
    raise NotImplementedError


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with a fresh random nonce. `aad` is authenticated but not stored.

    Raises ValueError if the key is not 32 bytes.
    """
    raise NotImplementedError


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Reverse encrypt(). Raises DecryptionError if anything was changed."""
    raise NotImplementedError


def encrypt_file(key: bytes, source, destination) -> None:
    """Encrypt a file in CHUNK_SIZE pieces so large files do not fill memory.

    Reordering, dropping or truncating chunks must be detected on decryption.
    """
    raise NotImplementedError


def decrypt_file(key: bytes, source, destination) -> None:
    """Reverse encrypt_file(). On failure raise DecryptionError and leave no output file."""
    raise NotImplementedError


class EncryptionWorker(threading.Thread):
    """Thread that encrypts messages from one queue into another.

    Extends the skeleton in the project specification. Putting None on
    plaintext_queue stops the thread. Each item on ciphertext_queue is a blob
    that decrypt() accepts.
    """

    def __init__(self, plaintext_queue, ciphertext_queue, key: bytes):
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key

    def run(self):
        raise NotImplementedError

"""Block cipher module: AES-256 in GCM mode.  Owner: Ahmed ElSayed

Blob layout returned by encrypt():  nonce (12 bytes) | tag (16 bytes) | ciphertext
"""
import threading

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from scs.errors import DecryptionError

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024


def generate_key() -> bytes:
    """Return a random 32-byte AES key from the OS random generator."""
    # get_random_bytes reads from os.urandom, the operating system's CSPRNG.
    return get_random_bytes(KEY_SIZE)


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with a fresh random nonce. `aad` is authenticated but not stored.

    Raises ValueError if the key is not 32 bytes.
    """
    # AES.new would also accept 16 and 24 byte keys; we want AES-256 only.
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES key must be {KEY_SIZE} bytes, got {len(key)}")
    # A GCM nonce must never repeat under one key, so draw a new one every call.
    # 12 bytes is the size GCM is designed for (PyCryptodome's default is 16).
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Reverse encrypt(). Raises DecryptionError if anything was changed."""
    if len(key) != KEY_SIZE:
        raise DecryptionError("wrong key length")
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise DecryptionError("ciphertext is too short")
    nonce = blob[:NONCE_SIZE]
    tag = blob[NONCE_SIZE:NONCE_SIZE + TAG_SIZE]
    ciphertext = blob[NONCE_SIZE + TAG_SIZE:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(aad)
    try:
        # Checks the tag before returning anything, so changed data is never released.
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        # Hide the library's error: the caller only needs to know it failed.
        raise DecryptionError("wrong key or the data was changed") from None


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
        while True:
            message = self.plaintext_queue.get()
            if message is None:
                break
            # encrypt() builds a new cipher with a new nonce for every message.
            # Reusing one GCM cipher object, as the specification's skeleton does,
            # fails in PyCryptodome and would repeat the nonce if it were allowed.
            self.ciphertext_queue.put(encrypt(self.key, message))

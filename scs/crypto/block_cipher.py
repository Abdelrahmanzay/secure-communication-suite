"""Block cipher module: AES-256 in GCM mode.  Owner: Ahmed ElSayed

Blob layout returned by encrypt():  nonce (12 bytes) | tag (16 bytes) | ciphertext
"""
import os
import struct
import tempfile
import threading
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from scs.errors import DecryptionError

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024

# Encrypted file layout: file ID (16 bytes), then one encrypt() blob per chunk.
FILE_ID_SIZE = 16
# Every chunk except the last holds exactly CHUNK_SIZE plaintext bytes.
_RECORD_SIZE = NONCE_SIZE + TAG_SIZE + CHUNK_SIZE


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


def _chunk_aad(file_id: bytes, index: int, is_last: bool) -> bytes:
    """AAD that ties a chunk to its file, its position and whether it ends the file."""
    return file_id + struct.pack(">QB", index, is_last)


def encrypt_file(key: bytes, source, destination) -> None:
    """Encrypt a file in CHUNK_SIZE pieces so large files do not fill memory.

    Reordering, dropping or truncating chunks must be detected on decryption.
    """
    # A random ID per file stops chunks being moved from one file to another.
    file_id = get_random_bytes(FILE_ID_SIZE)
    with open(source, "rb") as src, open(destination, "wb") as dst:
        dst.write(file_id)
        index = 0
        chunk = src.read(CHUNK_SIZE)
        while True:
            # Read one chunk ahead to know whether the current one is the last.
            # An empty file still gives one empty chunk marked as last.
            next_chunk = src.read(CHUNK_SIZE)
            is_last = not next_chunk
            dst.write(encrypt(key, chunk, _chunk_aad(file_id, index, is_last)))
            if is_last:
                break
            chunk = next_chunk
            index += 1


def decrypt_file(key: bytes, source, destination) -> None:
    """Reverse encrypt_file(). On failure raise DecryptionError and leave no output file."""
    destination = Path(destination)
    # Write to a temporary file in the same folder, so the final rename is atomic
    # and no half-verified plaintext ever appears under the real name.
    handle, temp_name = tempfile.mkstemp(dir=destination.parent, suffix=".part")
    try:
        with os.fdopen(handle, "wb") as out, open(source, "rb") as src:
            file_id = src.read(FILE_ID_SIZE)
            if len(file_id) != FILE_ID_SIZE:
                raise DecryptionError("file is too short")
            index = 0
            record = src.read(_RECORD_SIZE)
            if not record:
                raise DecryptionError("file has no chunks")
            while True:
                next_record = src.read(_RECORD_SIZE)
                # If the file was cut at a chunk boundary, this chunk was encrypted
                # with is_last False, so its tag check fails here.
                is_last = not next_record
                out.write(decrypt(key, record, _chunk_aad(file_id, index, is_last)))
                if is_last:
                    break
                record = next_record
                index += 1
        os.replace(temp_name, destination)
    except BaseException:
        # Covers DecryptionError and also I/O errors: remove partial plaintext.
        if os.path.exists(temp_name):
            os.remove(temp_name)
        raise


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

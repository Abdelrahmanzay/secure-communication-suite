"""Own tests for the block cipher module, on top of the contract tests."""
import queue

import pytest

from scs.crypto import block_cipher as bc
from scs.errors import DecryptionError

# Test Case 16 (AES-256, 96-bit IV, with AAD) from McGrew and Viega,
# "The Galois/Counter Mode of Operation (GCM)", the test vectors that
# NIST SP 800-38D refers to.
NIST_KEY = bytes.fromhex(
    "feffe9928665731c6d6a8f9467308308"
    "feffe9928665731c6d6a8f9467308308"
)
NIST_PLAINTEXT = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a"
    "86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525"
    "b16aedf5aa0de657ba637b39"
)
NIST_AAD = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
NIST_IV = bytes.fromhex("cafebabefacedbaddecaf888")
NIST_CIPHERTEXT = bytes.fromhex(
    "522dc1f099567d07f47f37a32a84427d"
    "643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838"
    "c5f61e6393ba7a0abcc9f662"
)
NIST_TAG = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")


def test_nist_vector_encrypt(monkeypatch):
    # Force the "random" nonce to the test vector's IV so the output is known.
    monkeypatch.setattr(bc, "get_random_bytes", lambda n: NIST_IV)
    blob = bc.encrypt(NIST_KEY, NIST_PLAINTEXT, NIST_AAD)
    assert blob == NIST_IV + NIST_TAG + NIST_CIPHERTEXT


def test_nist_vector_decrypt():
    blob = NIST_IV + NIST_TAG + NIST_CIPHERTEXT
    assert bc.decrypt(NIST_KEY, blob, NIST_AAD) == NIST_PLAINTEXT


def test_no_repeated_nonce_in_1000_encryptions():
    key = bc.generate_key()
    nonces = {bc.encrypt(key, b"same message")[:bc.NONCE_SIZE] for _ in range(1000)}
    assert len(nonces) == 1000


def test_keys_are_random():
    assert len({bc.generate_key() for _ in range(100)}) == 100


def test_wrong_key_length_on_decrypt():
    blob = bc.encrypt(bc.generate_key(), b"hello")
    with pytest.raises(DecryptionError):
        bc.decrypt(b"x" * 16, blob)


def _encrypt_three_chunks(tmp_path):
    key = bc.generate_key()
    data = b"A" * bc.CHUNK_SIZE + b"B" * bc.CHUNK_SIZE + b"C" * 10
    (tmp_path / "plain").write_bytes(data)
    bc.encrypt_file(key, tmp_path / "plain", tmp_path / "secret")
    return key, (tmp_path / "secret").read_bytes()


def test_swapped_chunks_are_rejected(tmp_path):
    key, data = _encrypt_three_chunks(tmp_path)
    record = bc.NONCE_SIZE + bc.TAG_SIZE + bc.CHUNK_SIZE
    header = bc.FILE_ID_SIZE
    first = data[header:header + record]
    second = data[header + record:header + 2 * record]
    swapped = data[:header] + second + first + data[header + 2 * record:]
    (tmp_path / "swapped").write_bytes(swapped)
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, tmp_path / "swapped", tmp_path / "out")
    assert not (tmp_path / "out").exists()
    assert list(tmp_path.glob("*.part")) == []


def test_chunk_from_another_file_is_rejected(tmp_path):
    key, data = _encrypt_three_chunks(tmp_path)
    # Same key and same content, but a different random file ID.
    bc.encrypt_file(key, tmp_path / "plain", tmp_path / "secret2")
    other = (tmp_path / "secret2").read_bytes()
    record = bc.NONCE_SIZE + bc.TAG_SIZE + bc.CHUNK_SIZE
    header = bc.FILE_ID_SIZE
    mixed = data[:header + record] + other[header + record:]
    (tmp_path / "mixed").write_bytes(mixed)
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, tmp_path / "mixed", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_wrong_key_leaves_no_output(tmp_path):
    _, data = _encrypt_three_chunks(tmp_path)
    with pytest.raises(DecryptionError):
        bc.decrypt_file(bc.generate_key(), tmp_path / "secret", tmp_path / "out")
    assert not (tmp_path / "out").exists()
    assert list(tmp_path.glob("*.part")) == []


def test_empty_file_round_trip(tmp_path):
    key = bc.generate_key()
    (tmp_path / "plain").write_bytes(b"")
    bc.encrypt_file(key, str(tmp_path / "plain"), str(tmp_path / "secret"))
    # File ID plus one empty chunk (nonce and tag only).
    assert (tmp_path / "secret").stat().st_size == bc.FILE_ID_SIZE + bc.NONCE_SIZE + bc.TAG_SIZE
    bc.decrypt_file(key, str(tmp_path / "secret"), str(tmp_path / "again"))
    assert (tmp_path / "again").read_bytes() == b""


def test_two_workers_many_messages():
    key = bc.generate_key()
    plain, cipher = queue.Queue(), queue.Queue()
    workers = [bc.EncryptionWorker(plain, cipher, key) for _ in range(2)]
    for worker in workers:
        worker.start()
    messages = [f"message {i}".encode() for i in range(200)]
    for message in messages:
        plain.put(message)
    for _ in workers:
        plain.put(None)  # one stop signal per worker
    for worker in workers:
        worker.join(5)
        assert not worker.is_alive()
    blobs = [cipher.get(timeout=1) for _ in messages]
    assert cipher.empty()
    # Two threads may finish in any order, so compare as sorted lists.
    assert sorted(bc.decrypt(key, blob) for blob in blobs) == sorted(messages)
    # Every blob got its own nonce, even with two threads sharing the key.
    assert len({blob[:bc.NONCE_SIZE] for blob in blobs}) == len(messages)

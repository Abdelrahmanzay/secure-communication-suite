import queue

import pytest

from scs.crypto import block_cipher as bc
from scs.errors import DecryptionError


def test_round_trip_and_layout():
    key = bc.generate_key()
    blob = bc.encrypt(key, b"hello", b"context")
    assert len(key) == 32
    assert len(blob) == 12 + 16 + 5
    assert bc.decrypt(key, blob, b"context") == b"hello"
    assert bc.encrypt(key, b"hello", b"context") != blob


def test_changes_are_detected():
    key = bc.generate_key()
    blob = bc.encrypt(key, b"hello", b"context")
    for position in (0, 12, 28):
        bad = bytearray(blob)
        bad[position] ^= 1
        with pytest.raises(DecryptionError):
            bc.decrypt(key, bytes(bad), b"context")
    with pytest.raises(DecryptionError):
        bc.decrypt(key, blob, b"other")
    with pytest.raises(DecryptionError):
        bc.decrypt(bc.generate_key(), blob, b"context")
    with pytest.raises(DecryptionError):
        bc.decrypt(key, b"short")


def test_key_length_is_checked():
    with pytest.raises(ValueError):
        bc.encrypt(b"short", b"hello")


@pytest.mark.parametrize("size", [0, 1, bc.CHUNK_SIZE, bc.CHUNK_SIZE * 2 + 5])
def test_file_round_trip(tmp_path, size):
    key = bc.generate_key()
    data = bytes(i % 251 for i in range(size))
    (tmp_path / "plain").write_bytes(data)
    bc.encrypt_file(key, tmp_path / "plain", tmp_path / "secret")
    bc.decrypt_file(key, tmp_path / "secret", tmp_path / "again")
    assert (tmp_path / "again").read_bytes() == data


def test_truncated_file_is_rejected(tmp_path):
    key = bc.generate_key()
    (tmp_path / "plain").write_bytes(b"a" * (bc.CHUNK_SIZE * 2))
    bc.encrypt_file(key, tmp_path / "plain", tmp_path / "secret")
    data = (tmp_path / "secret").read_bytes()
    for cut in (1, 100, bc.CHUNK_SIZE, len(data) // 2):
        (tmp_path / "cut").write_bytes(data[:-cut])
        with pytest.raises(DecryptionError):
            bc.decrypt_file(key, tmp_path / "cut", tmp_path / "out")
        assert not (tmp_path / "out").exists()


def test_worker_thread():
    key = bc.generate_key()
    plain, cipher = queue.Queue(), queue.Queue()
    worker = bc.EncryptionWorker(plain, cipher, key)
    bc.encrypt(key, b"")  # skips here while the module is unfinished
    worker.start()
    for text in (b"one", b"two", None):
        plain.put(text)
    worker.join(5)
    assert not worker.is_alive()
    assert [bc.decrypt(key, cipher.get(timeout=1)) for _ in range(2)] == [b"one", b"two"]

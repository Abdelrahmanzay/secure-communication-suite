"""Tests for scs.crypto.hashing beyond the shared contract tests."""
import hashlib
import os

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from scs.crypto import hashing

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_sha256_empty_input():
    assert hashing.sha256(b"").hex() == EMPTY_SHA256


def test_sha256_returns_32_bytes():
    assert len(hashing.sha256(os.urandom(100))) == 32


def test_empty_file(tmp_path):
    path = tmp_path / "empty"
    path.write_bytes(b"")
    assert hashing.sha256_file(path) == EMPTY_SHA256
    assert hashing.verify_file(path, EMPTY_SHA256)


@pytest.mark.parametrize(
    "size",
    [
        hashing.CHUNK_SIZE - 1,
        hashing.CHUNK_SIZE,
        hashing.CHUNK_SIZE + 1,
        3 * hashing.CHUNK_SIZE + 12345,
    ],
)
def test_file_around_and_above_one_chunk(tmp_path, size):
    data = os.urandom(size)
    path = tmp_path / "data"
    path.write_bytes(data)
    assert hashing.sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_verify_file_detects_one_changed_byte(tmp_path):
    path = tmp_path / "data"
    data = bytearray(os.urandom(2 * hashing.CHUNK_SIZE))
    path.write_bytes(data)
    published = hashing.sha256_file(path)
    data[-1] ^= 1
    path.write_bytes(data)
    assert not hashing.verify_file(path, published)


def test_verify_file_accepts_surrounding_whitespace(tmp_path):
    path = tmp_path / "data"
    path.write_bytes(b"abc")
    assert hashing.verify_file(path, "  " + hashing.sha256_file(path).upper() + "\n")


def test_verify_file_rejects_short_hash(tmp_path):
    path = tmp_path / "data"
    path.write_bytes(b"abc")
    assert not hashing.verify_file(path, hashing.sha256_file(path)[:-1])


def test_verify_file_missing_file(tmp_path):
    with pytest.raises(OSError):
        hashing.verify_file(tmp_path / "missing", EMPTY_SHA256)


def test_hmac_rfc4231_case_1():
    tag = hashing.hmac_sha256(b"\x0b" * 20, b"Hi There")
    assert tag.hex() == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def test_verify_hmac_rejects_wrong_key_and_bad_tags():
    key = os.urandom(32)
    tag = hashing.hmac_sha256(key, b"message")
    assert hashing.verify_hmac(key, b"message", tag)
    assert not hashing.verify_hmac(os.urandom(32), b"message", tag)
    assert not hashing.verify_hmac(key, b"message", tag[:-1])
    assert not hashing.verify_hmac(key, b"message", bytes(32))


def test_hkdf_rfc5869_case_2():
    # Longer inputs and an 82-byte output (three HMAC blocks).
    key = hashing.hkdf(
        bytes(range(0x00, 0x50)),
        bytes(range(0x60, 0xB0)),
        bytes(range(0xB0, 0x100)),
        82,
    )
    assert key.hex() == (
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87"
    )


def test_hkdf_rfc5869_case_3_empty_salt_and_info():
    key = hashing.hkdf(b"\x0b" * 22, b"", b"", 42)
    assert key.hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8"
    )


def test_hkdf_empty_salt_equals_zero_salt():
    secret = os.urandom(32)
    assert hashing.hkdf(secret, b"", b"x", 32) == hashing.hkdf(secret, bytes(32), b"x", 32)


@pytest.mark.parametrize("length", [1, 31, 32, 33, 64, 100, 128, 255 * 32])
def test_hkdf_matches_cryptography_library(length):
    secret, salt, info = os.urandom(32), os.urandom(16), b"test"
    expected = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)
    assert hashing.hkdf(secret, salt, info, length) == expected


def test_hkdf_shorter_output_is_prefix_of_longer():
    secret = os.urandom(32)
    assert hashing.hkdf(secret, b"s", b"i", 80)[:40] == hashing.hkdf(secret, b"s", b"i", 40)


def test_hkdf_info_separates_keys():
    secret = os.urandom(32)
    assert hashing.hkdf(secret, b"", b"encrypt", 32) != hashing.hkdf(secret, b"", b"mac", 32)


@pytest.mark.parametrize("length", [0, -1, 255 * 32 + 1])
def test_hkdf_rejects_bad_length(length):
    with pytest.raises(ValueError):
        hashing.hkdf(b"secret", b"", b"", length)

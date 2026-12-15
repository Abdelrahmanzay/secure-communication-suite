import re

import pytest

from scs.crypto import public_key as pk
from scs.errors import DecryptionError


def test_small_keys_are_refused():
    with pytest.raises(ValueError):
        pk.generate_keypair(1024)


def test_encrypt_round_trip(rsa_pair, other_pair):
    private, public = rsa_pair
    secret = pk.encrypt(public, b"k" * 32)
    assert pk.decrypt(private, secret) == b"k" * 32
    with pytest.raises(DecryptionError):
        pk.decrypt(other_pair[0], secret)


def test_signatures(rsa_pair, other_pair):
    private, public = rsa_pair
    signature = pk.sign(private, b"data")
    assert pk.verify(public, b"data", signature) is True
    assert pk.verify(public, b"datA", signature) is False
    assert pk.verify(other_pair[1], b"data", signature) is False
    assert pk.verify(public, b"data", b"junk") is False


def test_seal_any_size(rsa_pair, other_pair):
    private, public = rsa_pair
    data = b"z" * 100_000
    sealed = pk.seal(public, data)
    assert pk.open_sealed(private, sealed) == data
    with pytest.raises(DecryptionError):
        pk.open_sealed(other_pair[0], sealed)
    for bad in (b"", b"\x01", sealed[:200], sealed[:-1] + bytes([sealed[-1] ^ 1])):
        with pytest.raises(DecryptionError):
            pk.open_sealed(private, bad)


def test_fingerprint(rsa_pair, other_pair):
    text = pk.fingerprint(rsa_pair[1])
    assert re.fullmatch(r"([0-9A-F]{4} ){15}[0-9A-F]{4}", text)
    assert text != pk.fingerprint(other_pair[1])


def test_ecdh():
    a, b = pk.ecdh_keypair(), pk.ecdh_keypair()
    shared = pk.ecdh_shared(a[0], b[1])
    assert shared == pk.ecdh_shared(b[0], a[1])
    assert len(shared) == 32
    for bad in (b"short", b"\x00" * 32):
        with pytest.raises(ValueError):
            pk.ecdh_shared(a[0], bad)

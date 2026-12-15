from scs.crypto import hashing


def test_sha256_known_values():
    # FIPS 180-4 example
    assert hashing.sha256(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_file_hash(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"abc" * 100_000)
    digest = hashing.sha256_file(path)
    assert digest == hashing.sha256(b"abc" * 100_000).hex()
    assert hashing.verify_file(path, digest.upper())
    assert not hashing.verify_file(path, "0" * 64)


def test_hmac_known_value():
    # RFC 4231, test case 2
    tag = hashing.hmac_sha256(b"Jefe", b"what do ya want for nothing?")
    assert tag.hex() == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    assert hashing.verify_hmac(b"Jefe", b"what do ya want for nothing?", tag)
    assert not hashing.verify_hmac(b"Jefe", b"something else", tag)


def test_hkdf_known_value():
    # RFC 5869, test case 1
    key = hashing.hkdf(
        b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA)), 42
    )
    assert key.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )

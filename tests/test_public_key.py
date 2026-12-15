import pytest
from Crypto.PublicKey import RSA

from scs.crypto import public_key as pk
from scs.errors import DecryptionError


def test_oaep_limit(rsa_pair):
    private, public = rsa_pair
    # RFC 8017 section 7.1.1 reserves two SHA-256 digests plus two bytes.
    limit = RSA.import_key(public).size_in_bytes() - 2 * 32 - 2
    data = bytes(limit)
    assert pk.decrypt(private, pk.encrypt(public, data)) == data
    with pytest.raises(ValueError):
        pk.encrypt(public, data + b"x")


def test_signature_requires_correct_key(rsa_pair, other_pair):
    signature = pk.sign(rsa_pair[0], b"receipt")
    assert pk.verify(other_pair[1], b"receipt", signature) is False
    assert pk.verify(rsa_pair[1], b"receipt", b"\xff" * len(signature)) is False


def test_changed_wrapped_key(rsa_pair):
    private, public = rsa_pair
    sealed = bytearray(pk.seal(public, b"message"))
    sealed[2] ^= 1  # First byte after the length field.
    with pytest.raises(DecryptionError):
        pk.open_sealed(private, bytes(sealed))


def test_uniform_failure(rsa_pair):
    private, public = rsa_pair
    ciphertext = pk.encrypt(public, b"key")
    for key, data in [(private, ciphertext[:-1]), (b"invalid", ciphertext),
                      (private, bytes(len(ciphertext)))]:
        with pytest.raises(DecryptionError, match="^Decryption failed$"):
            pk.decrypt(key, data)


def test_fingerprint_survives_reexport(rsa_pair):
    private, public = rsa_pair
    assert private.startswith(b"-----BEGIN PRIVATE KEY-----")
    exported = RSA.import_key(private).public_key().export_key()
    assert pk.fingerprint(public) == pk.fingerprint(exported + b"\n")


def test_rfc7748_section_6_1():
    # Public test vector from RFC 7748, not a project credential.
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob_public = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert pk.ecdh_shared(alice, bob_public) == expected

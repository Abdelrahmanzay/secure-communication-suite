import base64
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from scs.auth.certificates import create_ca, issue_certificate, verify_certificate
from scs.auth.passwords import LOCK_SECONDS, MAX_FAILURES, UserDatabase
from scs.errors import AccountLockedError, AuthenticationError

RIGHT = "long password"
WRONG = "wrong password"


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def users(tmp_path, clock):
    database = UserDatabase(tmp_path / "users.json", clock=clock)
    database.register("alice", RIGHT)
    return database


def fail(users, times):
    for _ in range(times):
        assert users.verify("alice", WRONG) is False


# passwords


def test_same_password_gets_different_hashes(users, tmp_path):
    users.register("bob", RIGHT)
    saved = json.loads((tmp_path / "users.json").read_text())
    assert saved["alice"]["salt"] != saved["bob"]["salt"]
    assert saved["alice"]["hash"] != saved["bob"]["hash"]


def test_lock_survives_restart(users, tmp_path, clock):
    fail(users, MAX_FAILURES)
    reopened = UserDatabase(tmp_path / "users.json", clock=clock)
    with pytest.raises(AccountLockedError):
        reopened.verify("alice", RIGHT)


def test_failures_survive_restart(users, tmp_path, clock):
    fail(users, MAX_FAILURES - 1)
    reopened = UserDatabase(tmp_path / "users.json", clock=clock)
    fail(reopened, 1)
    with pytest.raises(AccountLockedError):
        reopened.verify("alice", RIGHT)


def test_correct_login_resets_counter(users):
    fail(users, MAX_FAILURES - 1)
    assert users.verify("alice", RIGHT) is True
    fail(users, MAX_FAILURES - 1)
    assert users.verify("alice", RIGHT) is True


def test_lock_ends_after_exactly_lock_seconds(users, clock):
    fail(users, MAX_FAILURES)
    clock.now += LOCK_SECONDS - 1
    with pytest.raises(AccountLockedError):
        users.verify("alice", RIGHT)
    clock.now += 1
    assert users.verify("alice", RIGHT) is True


def test_lock_is_per_account(users):
    users.register("bob", RIGHT)
    fail(users, MAX_FAILURES)
    assert users.verify("bob", RIGHT) is True


def test_change_password_counts_failures(users):
    for _ in range(MAX_FAILURES):
        with pytest.raises(AuthenticationError):
            users.change_password("alice", WRONG, "new password")
    with pytest.raises(AccountLockedError):
        users.change_password("alice", RIGHT, "new password")


def test_change_password_rejects_short_and_old(users):
    with pytest.raises(ValueError):
        users.change_password("alice", RIGHT, "short")
    users.change_password("alice", RIGHT, "new password")
    assert users.verify("alice", RIGHT) is False


def test_unknown_user_does_the_same_hashing(users, monkeypatch):
    from scs.auth import passwords

    calls = []
    real = passwords._hash
    monkeypatch.setattr(passwords, "_hash", lambda *a: calls.append(a) or real(*a))
    users.verify("alice", WRONG)
    users.verify("nobody", WRONG)
    assert len(calls) == 2
    assert not users.exists("nobody")


def test_damaged_file_is_not_overwritten(tmp_path):
    path = tmp_path / "users.json"
    path.write_text('{"alice": ')
    with pytest.raises(AuthenticationError):
        UserDatabase(path)
    assert path.read_text() == '{"alice": '


# certificates


@pytest.fixture(scope="module")
def ca(rsa_pair):
    return rsa_pair[0], create_ca("Test CA", rsa_pair[0])


def test_user_certificate_cannot_act_as_ca(ca, rsa_pair, other_pair):
    mallory = issue_certificate(*ca, "mallory", other_pair[1])
    forged = issue_certificate(other_pair[0], mallory, "alice", rsa_pair[1])
    # Neither the real CA nor mallory's own certificate may vouch for it.
    for issuer in (ca[1], mallory):
        with pytest.raises(AuthenticationError):
            verify_certificate(forged, issuer, "alice", "user")


def test_one_changed_byte_is_rejected(ca, other_pair):
    cert = x509.load_pem_x509_certificate(issue_certificate(*ca, "alice", other_pair[1]))
    good = cert.public_bytes(Encoding.DER)
    body_start = good.index(cert.tbs_certificate_bytes)
    # One byte in the name, one in the public key, one in the signature.
    for position in (
        good.index(b"alice", body_start),
        good.index(cert.public_key().public_numbers().n.to_bytes(256, "big")) + 100,
        len(good) - 1,
    ):
        changed = bytearray(good)
        changed[position] ^= 1
        with pytest.raises(AuthenticationError):
            verify_certificate(_pem(bytes(changed)), ca[1])


def _pem(der):
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def test_basic_constraints(ca, other_pair):
    def is_ca(pem):
        cert = x509.load_pem_x509_certificate(pem)
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca

    assert is_ca(ca[1]) is True
    assert is_ca(issue_certificate(*ca, "alice", other_pair[1])) is False


def test_junk_ca_is_rejected(ca, other_pair):
    cert = issue_certificate(*ca, "alice", other_pair[1])
    for junk in (b"", b"junk", None):
        with pytest.raises(AuthenticationError):
            verify_certificate(cert, junk)

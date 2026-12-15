import pytest

from scs.auth.certificates import create_ca, issue_certificate, verify_certificate
from scs.auth.passwords import LOCK_SECONDS, MAX_FAILURES, UserDatabase
from scs.crypto import public_key
from scs.errors import AccountLockedError, AuthenticationError


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def test_login(tmp_path):
    users = UserDatabase(tmp_path / "users.json")
    users.register("alice", "long password")
    assert users.verify("alice", "long password") is True
    assert users.verify("alice", "wrong password") is False
    assert users.verify("nobody", "long password") is False
    assert users.exists("alice") and not users.exists("nobody")
    assert "long password" not in (tmp_path / "users.json").read_text()
    assert UserDatabase(tmp_path / "users.json").verify("alice", "long password")


def test_register_errors(tmp_path):
    users = UserDatabase(tmp_path / "users.json")
    with pytest.raises(ValueError):
        users.register("alice", "short")
    users.register("alice", "long password")
    with pytest.raises(AuthenticationError):
        users.register("alice", "other password")


def test_lockout(tmp_path):
    clock = Clock()
    users = UserDatabase(tmp_path / "users.json", clock=clock)
    users.register("alice", "long password")
    for _ in range(MAX_FAILURES):
        assert users.verify("alice", "wrong password") is False
    with pytest.raises(AccountLockedError):
        users.verify("alice", "long password")
    clock.now += LOCK_SECONDS + 1
    assert users.verify("alice", "long password") is True


def test_change_password(tmp_path):
    users = UserDatabase(tmp_path / "users.json")
    users.register("alice", "long password")
    with pytest.raises(AuthenticationError):
        users.change_password("alice", "wrong password", "new password")
    users.change_password("alice", "long password", "new password")
    assert users.verify("alice", "new password") is True


@pytest.fixture(scope="module")
def ca(rsa_pair):
    return rsa_pair[0], create_ca("Test CA", rsa_pair[0])


def test_certificate_accepted(ca, other_pair):
    cert = issue_certificate(*ca, "alice", other_pair[1], role="user")
    key = verify_certificate(cert, ca[1], expected_name="alice", expected_role="user")
    assert public_key.fingerprint(key) == public_key.fingerprint(other_pair[1])


def test_certificate_rejected(ca, other_pair):
    private, public = other_pair
    cert = issue_certificate(*ca, "alice", public, role="user")
    fake_ca = create_ca("Test CA", private)
    fake = issue_certificate(private, fake_ca, "alice", public)
    expired = issue_certificate(*ca, "alice", public, days=-1)
    for bad, name, role in (
        (cert, "bob", "user"),
        (cert, "alice", "server"),
        (fake, "alice", "user"),
        (expired, "alice", "user"),
        (b"junk", "alice", "user"),
    ):
        with pytest.raises(AuthenticationError):
            verify_certificate(bad, ca[1], expected_name=name, expected_role=role)

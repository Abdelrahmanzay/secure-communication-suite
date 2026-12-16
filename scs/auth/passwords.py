"""Authentication module, part 1: password accounts.  Owner: Mariam Shemies"""
import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from scs.errors import AccountLockedError, AuthenticationError

MIN_PASSWORD_LENGTH = 8
MAX_FAILURES = 5
LOCK_SECONDS = 60
SALT_SIZE = 16
# The scrypt cost OWASP recommends together with r=8 and p=1. An account saved
# with another value can no longer log in.
SCRYPT_N = 2**17


def _hash(password: str, salt: bytes) -> bytes:
    # These settings need 128 MB of memory per guess, which is what makes
    # guessing on a GPU expensive. Python allows only 32 MB unless maxmem is
    # raised; 2**28 is 256 MB, because scrypt needs slightly more than 128 MB.
    return hashlib.scrypt(
        password.encode(), salt=salt, n=SCRYPT_N, r=8, p=1, maxmem=2**28, dklen=32
    )


def _check_length(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"passwords need at least {MIN_PASSWORD_LENGTH} characters")


class UserDatabase:
    """Accounts in a JSON file. Stores a random salt and a scrypt hash, never the password."""

    def __init__(self, path, clock=None):
        """`clock` returns the time in seconds. Tests pass a fake one for the lockout."""
        self._path = Path(path)
        # Wall clock time, because a lock must still make sense after a restart.
        self._clock = clock or time.time
        # An unknown user is checked against this salt and hash. No password
        # gives an all-zero hash in practice.
        self._dummy = {"salt": os.urandom(SALT_SIZE).hex(), "hash": bytes(32).hex()}
        self._users = {}
        if self._path.exists():
            try:
                self._users = json.loads(self._path.read_text())
            except ValueError as error:
                # Starting empty here would delete every account on the next save.
                raise AuthenticationError(f"{self._path.name} is damaged") from error

    def register(self, username: str, password: str) -> None:
        """Create an account.

        Raise ValueError for a short password and AuthenticationError if the
        username is taken.
        """
        _check_length(password)
        if self.exists(username):
            raise AuthenticationError("this username is taken")
        self._set_password(username, password)

    def verify(self, username: str, password: str) -> bool:
        """Check a login.

        After MAX_FAILURES wrong passwords in a row the account is locked for
        LOCK_SECONDS and verify() raises AccountLockedError, even for the right
        password. An unknown user returns False after the same amount of work,
        so timing does not reveal which usernames exist.
        """
        user = self._users.get(username)
        # Checked before the password, so a locked account gives no hint about
        # whether a guess was right.
        if user and self._clock() < user["locked_until"]:
            raise AccountLockedError("too many failed logins, try again later")

        record = user or self._dummy
        found = _hash(password, bytes.fromhex(record["salt"]))
        # compare_digest takes the same time wherever the first difference is.
        correct = hmac.compare_digest(found, bytes.fromhex(record["hash"]))

        if user and correct:
            user["failures"] = 0
        elif user:
            user["failures"] += 1
            if user["failures"] >= MAX_FAILURES:
                user["locked_until"] = self._clock() + LOCK_SECONDS
                user["failures"] = 0  # five new tries once the lock ends
        # Saved for an unknown user too: skipping the write would be a little
        # faster and would show that the username does not exist.
        self._save()
        return bool(user) and correct

    def exists(self, username: str) -> bool:
        return username in self._users

    def change_password(self, username: str, old: str, new: str) -> None:
        """Raise AuthenticationError if `old` is wrong."""
        _check_length(new)
        # verify() also counts failures, so this is not a way around the lock.
        if not self.verify(username, old):
            raise AuthenticationError("wrong username or password")
        self._set_password(username, new)

    def _set_password(self, username: str, password: str) -> None:
        # A new random salt each time: equal passwords get different hashes, and
        # an attacker has to guess for each user separately.
        salt = os.urandom(SALT_SIZE)
        self._users[username] = {
            "salt": salt.hex(),
            "hash": _hash(password, salt).hex(),
            "failures": 0,
            "locked_until": 0,
        }
        self._save()

    def _save(self) -> None:
        # os.replace swaps the whole file in one step, so a crash while writing
        # leaves the old file complete instead of a half-written one.
        temporary = self._path.with_name(self._path.name + ".tmp")
        temporary.write_text(json.dumps(self._users, indent=2))
        os.replace(temporary, self._path)

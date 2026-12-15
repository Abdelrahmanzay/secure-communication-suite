"""Authentication module, part 1: password accounts.  Owner: Mariam Shemies"""

MIN_PASSWORD_LENGTH = 8
MAX_FAILURES = 5
LOCK_SECONDS = 60


class UserDatabase:
    """Accounts in a JSON file. Stores a random salt and a scrypt hash, never the password."""

    def __init__(self, path, clock=None):
        """`clock` returns the time in seconds. Tests pass a fake one for the lockout."""
        raise NotImplementedError

    def register(self, username: str, password: str) -> None:
        """Create an account.

        Raise ValueError for a short password and AuthenticationError if the
        username is taken.
        """
        raise NotImplementedError

    def verify(self, username: str, password: str) -> bool:
        """Check a login.

        After MAX_FAILURES wrong passwords in a row the account is locked for
        LOCK_SECONDS and verify() raises AccountLockedError, even for the right
        password. An unknown user returns False after the same amount of work,
        so timing does not reveal which usernames exist.
        """
        raise NotImplementedError

    def exists(self, username: str) -> bool:
        raise NotImplementedError

    def change_password(self, username: str, old: str, new: str) -> None:
        """Raise AuthenticationError if `old` is wrong."""
        raise NotImplementedError

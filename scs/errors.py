"""Exceptions shared by every module."""


class SuiteError(Exception):
    """Base class, so callers can catch every suite error at once."""


class DecryptionError(SuiteError):
    """Wrong key, or the ciphertext was modified."""


class IntegrityError(SuiteError):
    """A hash, MAC or signature does not match the data."""


class KeyStoreError(SuiteError):
    """Wrong passphrase, missing key, or damaged key store file."""


class AuthenticationError(SuiteError):
    """Login failed or a certificate was rejected."""


class AccountLockedError(AuthenticationError):
    """Too many failed logins. Try again later."""


class ProtocolError(SuiteError):
    """The other side of the connection broke the protocol."""

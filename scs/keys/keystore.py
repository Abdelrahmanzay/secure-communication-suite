"""Key management module: encrypted key store.  Owner: Mostafa Amr

One JSON file holds every key of one user. The passphrase goes through scrypt
to get a key encryption key (KEK), and each secret is encrypted with AES-GCM
under the KEK. The key name, kind and version are passed as AAD, so entries
cannot be swapped inside the file.
"""


class KeyStore:
    """Use KeyStore.create() or KeyStore.open(), not the constructor directly."""

    @classmethod
    def create(cls, path, passphrase: str) -> "KeyStore":
        """Make a new empty store file. Raise KeyStoreError if the file exists."""
        raise NotImplementedError

    @classmethod
    def open(cls, path, passphrase: str) -> "KeyStore":
        """Open a store. Raise KeyStoreError for a wrong passphrase or damaged file."""
        raise NotImplementedError

    def add(self, name: str, kind: str, secret: bytes, public: bytes = b"") -> None:
        """Save a key. kind is 'aes' or 'rsa'. Raise KeyStoreError if the name is taken."""
        raise NotImplementedError

    def generate_aes(self, name: str) -> None:
        """Create a random AES key inside the store."""
        raise NotImplementedError

    def get(self, name: str, version: int | None = None) -> bytes:
        """Return the secret, newest version by default. Raise KeyStoreError if missing."""
        raise NotImplementedError

    def get_public(self, name: str) -> bytes:
        """Return the public part saved with add()."""
        raise NotImplementedError

    def names(self) -> list[str]:
        """Return the key names, sorted."""
        raise NotImplementedError

    def info(self, name: str) -> dict:
        """Return {'name', 'kind', 'version', 'created'} without decrypting the key."""
        raise NotImplementedError

    def rotate(self, name: str) -> int:
        """Replace an AES key with a new version and return its number.

        Old versions stay readable through get(name, version) so old files can
        still be decrypted.
        """
        raise NotImplementedError

    def delete(self, name: str) -> None:
        """Remove a key and all its versions."""
        raise NotImplementedError

    def change_passphrase(self, new_passphrase: str) -> None:
        """Encrypt every key again under a KEK from the new passphrase and a new salt."""
        raise NotImplementedError

    def export_key(self, name: str, recipient_public_pem: bytes) -> bytes:
        """Return an AES key sealed for another user (public_key.seal)."""
        raise NotImplementedError

    def import_key(self, name: str, sealed: bytes, private_pem: bytes) -> None:
        """Open a key produced by export_key() and add it under `name`."""
        raise NotImplementedError

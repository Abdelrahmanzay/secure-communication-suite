"""Key management module: encrypted key store.  Owner: Mostafa Amr

One JSON file holds every key of one user. The passphrase goes through scrypt
to get a key encryption key (KEK), and each secret is encrypted with AES-GCM
under the KEK. The key name, kind and version are passed as AAD, so entries
cannot be swapped inside the file.

File layout (all binary values are base64):

    {
      "format": 1,
      "kdf": {"name": "scrypt", "salt": ..., "n": 32768, "r": 8, "p": 1},
      "check": AES-GCM blob of a fixed text, to detect a wrong passphrase,
      "keys": {
        "<name>": {
          "kind": "aes" or "rsa",
          "public": public part, stored in clear because it is public,
          "versions": [{"version": 1, "created": "...", "secret": AES-GCM blob}, ...]
        }
      }
    }
"""
import base64
import binascii
import hashlib
import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from scs.crypto import block_cipher
from scs.errors import DecryptionError, KeyStoreError

FORMAT_VERSION = 1
KINDS = ("aes", "rsa")
AES_KEY_SIZE = 32

# scrypt cost: N=2**15, r=8 uses 32 MiB of memory per guess (RFC 7914, OWASP).
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SALT_SIZE = 16
# Upper limit for N read from a file, so a modified file cannot make open()
# use gigabytes of memory.
MAX_SCRYPT_N = 2**20

CHECK_TEXT = b"scs key store check"


def derive_kek(passphrase: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """Turn the passphrase into the 32-byte key encryption key with scrypt."""
    # scrypt needs 128*r*(n+p+2) bytes. Python's default limit is 32 MiB, which
    # is just too small for n=2**15, so we allow exactly what is needed plus 1 MiB.
    maxmem = 128 * r * (n + p + 2) + 2**20
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32)


def _aad(*fields) -> bytes:
    """Join fields so that two different lists can never give the same bytes.

    Each field is written as a 4-byte length followed by its bytes. Without the
    length, ("ab", "c") and ("a", "bc") would both become "abc".
    """
    out = b""
    for field in fields:
        if isinstance(field, str):
            field = field.encode("utf-8")
        elif isinstance(field, int):
            field = str(field).encode("ascii")
        out += len(field).to_bytes(4, "big") + field
    return out


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text) -> bytes:
    # validate=True refuses characters outside the base64 alphabet
    return base64.b64decode(text, validate=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _write_atomic(path: Path, data: dict) -> None:
    """Write the whole file to a temporary file, then swap it in with os.replace.

    os.replace is atomic, so after a crash the file is either the old store or
    the new one, never half of each.
    """
    folder = path.parent
    folder.mkdir(parents=True, exist_ok=True)
    # mkstemp creates the file readable only by its owner on Linux and macOS
    handle, temp_name = tempfile.mkstemp(dir=folder, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())  # make sure the bytes are on disk before the swap
        os.replace(temp_name, path)
    except BaseException:
        if os.path.exists(temp_name):
            os.remove(temp_name)
        raise


class KeyStore:
    """Use KeyStore.create() or KeyStore.open(), not the constructor directly."""

    def __init__(self, path, data: dict, kek: bytes):
        self._path = Path(path)
        self._data = data
        self._kek = kek

    # ----- opening and saving -----

    @classmethod
    def create(cls, path, passphrase: str) -> "KeyStore":
        """Make a new empty store file. Raise KeyStoreError if the file exists."""
        path = Path(path)
        if path.exists():
            raise KeyStoreError(f"{path} already exists")
        if not passphrase:
            raise KeyStoreError("the passphrase must not be empty")
        salt = secrets.token_bytes(SALT_SIZE)
        kek = derive_kek(passphrase, salt)
        data = {
            "format": FORMAT_VERSION,
            "kdf": {"name": "scrypt", "salt": _b64(salt), "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
            "check": _b64(block_cipher.encrypt(kek, CHECK_TEXT, _aad("check"))),
            "keys": {},
        }
        store = cls(path, data, kek)
        store._save()
        return store

    @classmethod
    def open(cls, path, passphrase: str) -> "KeyStore":
        """Open a store. Raise KeyStoreError for a wrong passphrase or damaged file."""
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise KeyStoreError(f"{path} does not exist") from None
        except (OSError, ValueError):
            raise KeyStoreError(f"{path} is damaged or not a key store") from None
        salt, n, r, p = _check_structure(data)

        kek = derive_kek(passphrase, salt, n, r, p)
        try:
            check = block_cipher.decrypt(kek, _unb64(data["check"]), _aad("check"))
        except DecryptionError:
            # A wrong passphrase gives a wrong KEK, and GCM then rejects the tag
            raise KeyStoreError("wrong passphrase, or the key store was modified") from None
        if check != CHECK_TEXT:
            raise KeyStoreError("wrong passphrase, or the key store was modified")
        return cls(path, data, kek)

    def _save(self) -> None:
        _write_atomic(self._path, self._data)

    # ----- adding and reading keys -----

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

    # ----- changing keys -----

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

    # ----- sharing keys with other users -----

    def export_key(self, name: str, recipient_public_pem: bytes) -> bytes:
        """Return an AES key sealed for another user (public_key.seal)."""
        raise NotImplementedError

    def import_key(self, name: str, sealed: bytes, private_pem: bytes) -> None:
        """Open a key produced by export_key() and add it under `name`."""
        raise NotImplementedError


def _check_structure(data) -> tuple[bytes, int, int, int]:
    """Check the shape of a loaded file and return (salt, n, r, p).

    Done once in open(), so the other methods can trust the structure and
    a damaged file gives one clear KeyStoreError instead of a random crash.
    """
    damaged = KeyStoreError("the key store file is damaged")
    try:
        if data["format"] != FORMAT_VERSION:
            raise KeyStoreError(f"unsupported key store format {data['format']!r}")
        kdf = data["kdf"]
        n, r, p = kdf["n"], kdf["r"], kdf["p"]
        if kdf["name"] != "scrypt" or not all(type(x) is int for x in (n, r, p)):
            raise damaged
        # n must be a power of two; the limits stop a modified file from asking
        # for huge memory or time
        if not (2 <= n <= MAX_SCRYPT_N and n & (n - 1) == 0 and 1 <= r <= 32 and 1 <= p <= 16):
            raise damaged
        salt = _unb64(kdf["salt"])
        _unb64(data["check"])
        if not isinstance(data["keys"], dict):
            raise damaged
        for entry in data["keys"].values():
            if entry["kind"] not in KINDS or not entry["versions"]:
                raise damaged
            _unb64(entry["public"])
            numbers = [item["version"] for item in entry["versions"]]
            if any(type(v) is not int or v < 1 for v in numbers) or len(set(numbers)) != len(numbers):
                raise damaged
            for item in entry["versions"]:
                if not isinstance(item["created"], str):
                    raise damaged
                _unb64(item["secret"])
    except (KeyError, TypeError, ValueError, AttributeError, binascii.Error):
        raise damaged from None
    return salt, n, r, p

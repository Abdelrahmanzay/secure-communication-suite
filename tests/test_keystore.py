"""Tests for the key store beyond the contract: tampering, rotation, sharing, storage."""
import base64
import json
import os

import pytest

from scs.errors import KeyStoreError
from scs.keys import keystore
from scs.keys.keystore import KeyStore

PASS = "passphrase 1"


@pytest.fixture
def path(tmp_path):
    return tmp_path / "k.keystore"


@pytest.fixture
def store(path):
    return KeyStore.create(path, PASS)


def load(path):
    return json.loads(path.read_text())


def save(path, data):
    path.write_text(json.dumps(data))


# ----- tampering with the file -----

def test_swapped_entries_are_rejected(path, store):
    store.generate_aes("a")
    store.generate_aes("b")
    data = load(path)
    keys = data["keys"]
    keys["a"]["versions"], keys["b"]["versions"] = keys["b"]["versions"], keys["a"]["versions"]
    save(path, data)
    opened = KeyStore.open(path, PASS)
    for name in ("a", "b"):
        with pytest.raises(KeyStoreError):
            opened.get(name)


def test_changed_kind_is_rejected(path, store):
    store.add("id", "rsa", b"private part", b"public part")
    data = load(path)
    data["keys"]["id"]["kind"] = "aes"
    save(path, data)
    with pytest.raises(KeyStoreError):
        KeyStore.open(path, PASS).get("id")


def test_changed_version_is_rejected(path, store):
    store.generate_aes("files")
    store.rotate("files")
    data = load(path)
    versions = data["keys"]["files"]["versions"]
    versions[0]["version"], versions[1]["version"] = 2, 1
    save(path, data)
    opened = KeyStore.open(path, PASS)
    with pytest.raises(KeyStoreError):
        opened.get("files")
    with pytest.raises(KeyStoreError):
        opened.get("files", 1)


def test_replaced_public_part_is_rejected(path, store):
    store.add("id", "rsa", b"private part", b"public part")
    data = load(path)
    data["keys"]["id"]["public"] = base64.b64encode(b"attacker public").decode()
    save(path, data)
    with pytest.raises(KeyStoreError):
        KeyStore.open(path, PASS).get_public("id")


def test_changed_check_value_is_rejected(path, store):
    data = load(path)
    blob = bytearray(base64.b64decode(data["check"]))
    blob[-1] ^= 1
    data["check"] = base64.b64encode(bytes(blob)).decode()
    save(path, data)
    with pytest.raises(KeyStoreError):
        KeyStore.open(path, PASS)


@pytest.mark.parametrize("change", [
    lambda d: d["kdf"].update(n=2**30),  # would need 128 GiB of memory
    lambda d: d["kdf"].update(n=1000),  # not a power of two
    lambda d: d.update(format=99),
    lambda d: d["kdf"].update(salt="not base64!"),
    lambda d: d.update(keys=[]),
])
def test_bad_header_is_rejected(path, store, change):
    data = load(path)
    change(data)
    save(path, data)
    with pytest.raises(KeyStoreError):
        KeyStore.open(path, PASS)


def test_missing_file(tmp_path):
    with pytest.raises(KeyStoreError):
        KeyStore.open(tmp_path / "none", PASS)


# ----- rotation and passphrase change -----

def test_all_versions_survive_passphrase_change(path, store):
    store.generate_aes("files")
    store.rotate("files")
    store.rotate("files")
    store.add("id", "rsa", b"private part", b"public part")
    before = [store.get("files", v) for v in (1, 2, 3)]
    old_salt = load(path)["kdf"]["salt"]

    store.change_passphrase("passphrase 2")

    assert load(path)["kdf"]["salt"] != old_salt
    opened = KeyStore.open(path, "passphrase 2")
    assert [opened.get("files", v) for v in (1, 2, 3)] == before
    assert opened.get("id") == b"private part"
    assert opened.get_public("id") == b"public part"


def test_rsa_key_cannot_be_rotated(store):
    store.add("id", "rsa", b"private part", b"public part")
    with pytest.raises(KeyStoreError):
        store.rotate("id")


def test_missing_version(store):
    store.generate_aes("files")
    with pytest.raises(KeyStoreError):
        store.get("files", 2)


@pytest.mark.parametrize("name, kind, secret", [
    ("short", "aes", b"k" * 16),
    ("bad kind", "des", b"k" * 8),
    ("", "aes", b"k" * 32),
    ("text", "aes", "k" * 32),
])
def test_bad_keys_are_refused(store, name, kind, secret):
    with pytest.raises(KeyStoreError):
        store.add(name, kind, secret)


def test_info_does_not_need_secret(store):
    store.generate_aes("files")
    store.rotate("files")
    info = store.info("files")
    assert (info["name"], info["kind"], info["version"]) == ("files", "aes", 2)
    assert info["created"]


def test_delete_missing_key(store):
    with pytest.raises(KeyStoreError):
        store.delete("missing")


# ----- sharing keys -----

def test_import_with_wrong_private_key(tmp_path, store, rsa_pair, other_pair):
    store.generate_aes("files")
    sealed = store.export_key("files", rsa_pair[1])
    other = KeyStore.create(tmp_path / "other.keystore", "passphrase 3")
    with pytest.raises(KeyStoreError):
        other.import_key("from_alice", sealed, other_pair[0])
    assert other.names() == []


def test_rsa_private_key_cannot_be_exported(store, rsa_pair):
    store.add("id", "rsa", b"private part", b"public part")
    with pytest.raises(KeyStoreError):
        store.export_key("id", rsa_pair[1])


# ----- what is on disk -----

def test_no_secret_in_file(path, store):
    store.generate_aes("files")
    store.rotate("files")
    store.add("id", "rsa", b"my private rsa key", b"public part")
    raw = path.read_bytes()
    for secret in (store.get("files", 1), store.get("files", 2), b"my private rsa key"):
        assert secret not in raw
        assert base64.b64encode(secret) not in raw
        assert secret.hex().encode() not in raw
    assert PASS.encode() not in raw
    # Names and kinds may be visible (requirement S8)
    assert b"files" in raw and b"rsa" in raw


def test_crash_while_saving_keeps_old_file(path, store, monkeypatch):
    store.generate_aes("files")

    def crash(src, dst):
        raise OSError("power cut")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        store.generate_aes("second")
    monkeypatch.undo()
    assert KeyStore.open(path, PASS).names() == ["files"]
    assert [p.name for p in path.parent.iterdir()] == [path.name]  # no temporary file left


def test_aad_encoding_is_unambiguous():
    assert keystore._aad("ab", "c") != keystore._aad("a", "bc")
    assert keystore._aad("files", "aes", 1) != keystore._aad("files", "aes", 11)
    assert keystore._aad("a", "") != keystore._aad("a")

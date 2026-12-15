import json

import pytest

from scs.errors import KeyStoreError
from scs.keys.keystore import KeyStore


@pytest.fixture
def store(tmp_path):
    return KeyStore.create(tmp_path / "k.keystore", "passphrase 1")


def test_saved_and_reopened(tmp_path, store):
    store.add("id", "rsa", b"private part", b"public part")
    again = KeyStore.open(tmp_path / "k.keystore", "passphrase 1")
    assert again.get("id") == b"private part"
    assert again.get_public("id") == b"public part"
    assert again.names() == ["id"]
    assert b"private part" not in (tmp_path / "k.keystore").read_bytes()


def test_errors(tmp_path, store):
    store.add("id", "aes", b"k" * 32)
    for action in (
        lambda: KeyStore.create(tmp_path / "k.keystore", "passphrase 1"),
        lambda: KeyStore.open(tmp_path / "k.keystore", "wrong"),
        lambda: store.add("id", "aes", b"k" * 32),
        lambda: store.get("missing"),
    ):
        with pytest.raises(KeyStoreError):
            action()


def test_wrong_passphrase_on_empty_store(tmp_path, store):
    with pytest.raises(KeyStoreError):
        KeyStore.open(tmp_path / "k.keystore", "wrong")


def test_damaged_file(tmp_path, store):
    (tmp_path / "k.keystore").write_text("{not json")
    with pytest.raises(KeyStoreError):
        KeyStore.open(tmp_path / "k.keystore", "passphrase 1")
    (tmp_path / "k.keystore").write_text(json.dumps({"a": 1}))
    with pytest.raises(KeyStoreError):
        KeyStore.open(tmp_path / "k.keystore", "passphrase 1")


def test_rotation_keeps_old_versions(store):
    store.generate_aes("files")
    first = store.get("files")
    assert store.rotate("files") == 2
    assert store.get("files") != first
    assert store.get("files", 1) == first
    assert store.info("files")["version"] == 2


def test_change_passphrase(tmp_path, store):
    store.generate_aes("files")
    key = store.get("files")
    store.change_passphrase("passphrase 2")
    with pytest.raises(KeyStoreError):
        KeyStore.open(tmp_path / "k.keystore", "passphrase 1")
    assert KeyStore.open(tmp_path / "k.keystore", "passphrase 2").get("files") == key


def test_delete(store):
    store.generate_aes("files")
    store.delete("files")
    assert store.names() == []


def test_key_distribution(tmp_path, store, rsa_pair):
    private, public = rsa_pair
    store.generate_aes("files")
    other = KeyStore.create(tmp_path / "other.keystore", "passphrase 3")
    other.import_key("from_alice", store.export_key("files", public), private)
    assert other.get("from_alice") == store.get("files")

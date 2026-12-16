import pytest

from conftest import PASSWORD
from scs.cli import main
from scs.keys.keystore import KeyStore


@pytest.fixture(autouse=True)
def password(monkeypatch):
    monkeypatch.setenv("SCS_PASSWORD", PASSWORD)


def test_file_encryption_with_rotation(all_modules, tmp_path, capsys):
    store = str(tmp_path / "my.keystore")
    plain, secret, again = (str(tmp_path / n) for n in ("a.txt", "a.enc", "b.txt"))
    (tmp_path / "a.txt").write_text("at rest")
    assert main(["keys", "create", "--store", store]) == 0
    assert main(["keys", "new", "files", "--store", store]) == 0
    assert main(["encrypt-file", plain, secret, "--key", "files", "--store", store]) == 0
    assert main(["keys", "rotate", "files", "--store", store]) == 0
    assert main(["decrypt-file", secret, again, "--key", "files", "--store", store]) == 1
    assert main(
        ["decrypt-file", secret, again, "--key", "files", "--key-version", "1", "--store", store]
    ) == 0
    assert (tmp_path / "b.txt").read_text() == "at rest"


def test_hash(all_modules, tmp_path, capsys):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    assert main(["hash", str(path)]) == 0
    digest = capsys.readouterr().out.strip()
    assert main(["hash", str(path), "--check", digest]) == 0
    assert main(["hash", str(path), "--check", "0" * 64]) == 1


def test_register_send_and_read(server, new_client, tmp_path, capsys):
    new_client("bob")
    common = [
        "--server", "{}:{}".format(*server.address),
        "--ca", str(server.data / "ca.pem"),
    ]
    alice = [*common, "--user", "alice", "--home", str(tmp_path / "home_alice")]
    bob = [*common, "--user", "bob", "--home", str(tmp_path / "home_bob")]
    assert main(["register", *alice]) == 0
    assert main(["send", *alice, "bob", "hello"]) == 0
    capsys.readouterr()
    assert main(["inbox", *bob, "--certificate"]) == 0
    assert "alice: hello" in capsys.readouterr().out


def test_errors_are_one_line(all_modules, tmp_path, capsys):
    assert main(["keys", "list", "--store", str(tmp_path / "none")]) == 1
    assert capsys.readouterr().err.startswith("Error: ")


def test_share_a_key(server, new_client, tmp_path, capsys):
    new_client("bob")
    common = ["--server", "{}:{}".format(*server.address), "--ca", str(server.data / "ca.pem")]
    alice = [*common, "--user", "alice", "--home", str(tmp_path / "home_alice")]
    bob = [*common, "--user", "bob", "--home", str(tmp_path / "home_bob")]
    mine, his = str(tmp_path / "a.keystore"), str(tmp_path / "b.keystore")
    assert main(["register", *alice]) == 0
    assert main(["keys", "create", "--store", mine]) == 0
    assert main(["keys", "create", "--store", his]) == 0
    assert main(["keys", "new", "project", "--store", mine]) == 0
    assert main(["share-key", *alice, "bob", "project", "--store", mine]) == 0
    assert main(["inbox", *bob, "--save-to", str(tmp_path / "in")]) == 0
    received = str(tmp_path / "in" / "project.sealedkey")
    assert main(["receive-key", *bob, received, "project", "--store", his]) == 0
    assert KeyStore.open(his, PASSWORD).get("project") == KeyStore.open(mine, PASSWORD).get("project")

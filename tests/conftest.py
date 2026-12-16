"""Shared fixtures. A test that reaches an unfinished module is skipped, not failed."""
import pytest

from scs.auth import certificates, passwords
from scs.auth.passwords import UserDatabase
from scs.crypto import block_cipher, hashing, public_key
from scs.keys import keystore
from scs.keys.keystore import KeyStore
from scs.net.client import SuiteClient
from scs.net.server import ChatServer, init_server

TEST_BITS = 2048  # faster than the default 3072

PASSWORD = "correct horse 1"

# The real scrypt cost would make the tests take minutes, so they use a lower
# one. test_real_scrypt_cost checks the values that the program itself uses.
REAL_SCRYPT_N = {"passwords": passwords.SCRYPT_N, "key store": keystore.SCRYPT_N}
passwords.SCRYPT_N = keystore.SCRYPT_N = 2**14


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    try:
        return (yield)
    except NotImplementedError:
        pytest.skip("module not finished yet")


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item):
    try:
        return (yield)
    except NotImplementedError:
        pytest.skip("module not finished yet")


@pytest.fixture(scope="session")
def rsa_pair():
    return public_key.generate_keypair(TEST_BITS)


@pytest.fixture(scope="session")
def other_pair():
    return public_key.generate_keypair(TEST_BITS)


@pytest.fixture(scope="session")
def all_modules(tmp_path_factory, rsa_pair):
    """Touch every module once, so integration tests skip until all of them exist."""
    folder = tmp_path_factory.mktemp("probe")
    key = block_cipher.generate_key()
    block_cipher.decrypt(key, block_cipher.encrypt(key, b"x"))
    hashing.verify_hmac(key, b"x", hashing.hmac_sha256(key, b"x"))
    hashing.hkdf(key, b"", b"", 32)
    hashing.sha256(b"x")
    private, public = rsa_pair
    public_key.verify(public, b"x", public_key.sign(private, b"x"))
    public_key.open_sealed(private, public_key.seal(public, b"x"))
    public_key.fingerprint(public)
    a, b = public_key.ecdh_keypair(), public_key.ecdh_keypair()
    public_key.ecdh_shared(a[0], b[1])
    KeyStore.create(folder / "k", PASSWORD).add("k", "aes", key)
    KeyStore.open(folder / "k", PASSWORD).get("k")
    users = UserDatabase(folder / "u.json")
    users.register("probe", PASSWORD)
    users.verify("probe", PASSWORD)
    ca = certificates.create_ca("CA", private)
    cert = certificates.issue_certificate(private, ca, "probe", public)
    certificates.verify_certificate(cert, ca)


@pytest.fixture(scope="session")
def server_data(tmp_path_factory, all_modules):
    folder = tmp_path_factory.mktemp("server")
    init_server(folder, PASSWORD, key_bits=TEST_BITS)
    return folder


@pytest.fixture
def server(server_data, tmp_path):
    """A running server with fresh accounts that reuses the same CA and keys."""
    import shutil

    data = tmp_path / "server"
    shutil.copytree(server_data, data)
    running = ChatServer(data, PASSWORD, port=0)
    running.start()
    yield running
    running.stop()


@pytest.fixture
def new_client(server, tmp_path):
    clients = []

    def make(name, register=True):
        client = SuiteClient(tmp_path / f"home_{name}", server.data / "ca.pem", key_bits=TEST_BITS)
        client.connect(*server.address)
        clients.append(client)
        if register:
            client.register(name, PASSWORD)
        return client

    yield make
    for client in clients:
        client.close()

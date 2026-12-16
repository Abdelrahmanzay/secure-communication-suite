"""Tests for the desktop window's logic, with a fake client instead of a server."""
import queue
import threading

import pytest

from scs.errors import AuthenticationError, KeyStoreError
from scs.gui.logic import BLOCKED, LoginForm, SuiteController, Worker, describe_error, parse_address
from scs.net.envelope import Message


class FakeClient:
    """Stands in for SuiteClient: records each call and the thread it ran on."""

    made = []  # every FakeClient created, newest last
    login_error = None  # a test puts an exception here to make login fail

    def __init__(self, home, ca_cert):
        self.calls = []
        self.threads = set()
        self.inbox = []
        self.closed = False
        FakeClient.made.append(self)

    def record(self, *call):
        self.calls.append(call)
        self.threads.add(threading.get_ident())

    def connect(self, host, port):
        self.record("connect", host, port)

    def register(self, username, password):
        self.record("register", username)

    def login(self, username, password, use_certificate):
        self.record("login", username, use_certificate)
        if self.login_error:
            raise self.login_error

    def list_users(self):
        return ["alice", "bob"]

    def fingerprint(self, username):
        return "fp-" + username

    def send_message(self, to, text):
        self.record("send", to, text)

    def fetch(self):
        self.record("fetch")
        messages = self.inbox
        self.inbox = []
        return messages

    def save_file(self, message, folder):
        self.record("save_file", message.filename, folder)
        return folder / message.filename

    def close(self):
        self.closed = True


class FakeKeyStore:
    def get(self, name):
        if name != "files":
            raise KeyStoreError(f"no key named {name}")
        return bytes(32)


def open_fake_store(path, passphrase):
    return FakeKeyStore()


@pytest.fixture
def controller():
    FakeClient.made.clear()
    made = SuiteController(FakeClient, open_fake_store)
    yield made
    made.stop()


def finish(controller):
    """Wait until the worker has run every job, then read results like the window does."""
    controller.jobs.join()
    return controller.poll()


def log_in(controller, tmp_path, register=False):
    form = LoginForm("127.0.0.1:9461", "ca.pem", str(tmp_path), "alice", "secret")
    controller.log_in(form, register)
    assert finish(controller) == [("logged_in", "alice")]
    return FakeClient.made[-1]


def test_worker_runs_every_job_on_one_thread_and_survives_errors():
    jobs, results = queue.Queue(), queue.Queue()
    worker = Worker(jobs, results)
    worker.start()
    jobs.put(("first", threading.get_ident, ()))
    jobs.put(("broken", int, ("not a number",)))
    jobs.put(("last", threading.get_ident, ()))
    jobs.put(None)
    worker.join(timeout=2)
    first, broken, last = results.get(), results.get(), results.get()
    assert first[1] == last[1] == worker.ident != threading.get_ident()
    assert broken[0] == "broken" and isinstance(broken[2], ValueError)


def test_address_and_error_text():
    assert parse_address(" 10.0.0.5:9461 ") == ("10.0.0.5", 9461)
    for bad in ["", "10.0.0.5", ":9461", "host:port", "host:70000"]:
        with pytest.raises(ValueError):
            parse_address(bad)
    assert describe_error(ConnectionRefusedError()) == "The server refused the connection. Is it running?"
    assert describe_error(FileNotFoundError(2, "No such file", "ca.pem")) == "File or folder not found: ca.pem"


def test_log_in_and_register_run_on_the_worker(controller, tmp_path):
    client = log_in(controller, tmp_path)
    assert client.calls == [("connect", "127.0.0.1", 9461), ("login", "alice", False)]
    assert threading.get_ident() not in client.threads
    client = log_in(controller, tmp_path, register=True)
    assert ("register", "alice") in client.calls
    bad_form = LoginForm("127.0.0.1:9461", "ca.pem", str(tmp_path), " ", "secret")
    assert controller.log_in(bad_form, False) == "Enter a username and a password."


def test_failed_login_closes_the_connection(controller, tmp_path, monkeypatch):
    monkeypatch.setattr(FakeClient, "login_error", AuthenticationError("wrong password"))
    controller.log_in(LoginForm("127.0.0.1:9461", "ca.pem", str(tmp_path), "alice", "x"), False)
    assert finish(controller) == [("error", "Login or identity check failed: wrong password")]
    assert FakeClient.made[-1].closed and controller.username is None


def test_received_text_files_and_rejected_messages(controller, tmp_path):
    client = log_in(controller, tmp_path)
    client.inbox = [
        Message("bob", "alice", "text", b"hello", sent_at=1.0),
        Message("bob", "alice", "file", b"data", "notes.pdf", 2.0),
        Message("?", "alice", "rejected", b"", error="signature does not match"),
    ]
    controller.check_messages()
    assert finish(controller) == [("checked", ["bob", "bob", BLOCKED])]
    # the file was saved with save_file into the data folder's downloads
    assert ("save_file", "notes.pdf", tmp_path / "downloads") in client.calls
    texts = [line.text for line in controller.conversations["bob"]]
    assert texts == ["hello", f"Sent a file, saved to {tmp_path / 'downloads' / 'notes.pdf'}"]
    # the rejected message is under "Blocked messages", not under any person
    blocked = controller.conversations[BLOCKED]
    assert [(line.kind, line.text) for line in blocked] == [("blocked", "signature does not match")]
    assert controller.users == [BLOCKED, "bob"]


def test_checks_do_not_pile_up(controller, tmp_path):
    client = log_in(controller, tmp_path)
    controller.check_messages()
    controller.check_messages()  # the first check has not been read yet
    finish(controller)
    controller.check_messages()
    finish(controller)
    assert client.calls.count(("fetch",)) == 2


def test_send_fingerprint_and_log_out(controller, tmp_path):
    client = log_in(controller, tmp_path)
    assert controller.send_text(BLOCKED, "hi") == "Choose a person to send to."
    assert controller.send_text("bob", "   ") == "Type a message first."
    controller.send_text("bob", "  hi  ")
    controller.select_user("bob")
    assert finish(controller) == [("sent", "bob"), ("fingerprint", ("bob", "fp-bob"))]
    assert ("send", "bob", "hi") in client.calls
    assert controller.conversations["bob"][0].kind == "mine"
    controller.log_out()
    finish(controller)
    assert client.closed and controller.username is None


def test_encrypt_then_decrypt(controller, tmp_path):
    plain, secret, back = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "b.txt"
    plain.write_bytes(b"at rest")
    controller.crypt_file(True, "my.keystore", "pass", "files", str(plain), str(secret))
    controller.crypt_file(False, "my.keystore", "pass", "files", str(secret), str(back))
    controller.crypt_file(False, "my.keystore", "pass", "missing", str(secret), str(back))
    events = finish(controller)
    assert [name for name, _ in events] == ["file_done", "file_done", "error"]
    assert back.read_bytes() == b"at rest"
    assert controller.crypt_file(True, "s", "p", "files", "a", "a") == (
        "The output file must be different from the input file.")


def test_check_file_hash(controller, tmp_path):
    from scs.crypto import hashing

    hashing.sha256(b"")  # skips this test until the hashing module is merged
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    controller.check_file(str(path), "")
    controller.check_file(str(path), digest.upper())
    controller.check_file(str(path), "0" * 64)
    assert finish(controller) == [("hash", (digest, None)), ("hash", (digest, True)), ("hash", (digest, False))]


def test_window_opens_on_the_login_screen(controller):
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    from scs.gui.app import SuiteApp

    app = SuiteApp(root, controller)
    root.update()
    assert app.login.winfo_ismapped() and not app.main.winfo_ismapped()
    root.destroy()


def test_keys_tab_manages_a_real_store(tmp_path):
    controller = SuiteController(FakeClient)
    path = str(tmp_path / "my.keystore")

    def run(*args):
        assert controller.manage_keys(*args) is None
        ((event, value),) = finish(controller)
        return event, value

    try:
        assert controller.create_store(path, "passphrase 1") is None
        assert finish(controller) == [("keys", ("Key store created", []))]
        run("new", path, "passphrase 1", "files")
        event, (text, keys) = run("rotate", path, "passphrase 1", "files")
        assert text == "files is now at version 2"
        assert [(key["name"], key["version"]) for key in keys] == [("files", 2)]
        assert run("delete", path, "passphrase 1", "files")[1] == ("Deleted the key files", [])
        event, text = run("list", path, "wrong")
        assert event == "error" and "passphrase" in text
    finally:
        controller.stop()


def test_keys_tab_asks_for_missing_input(controller):
    assert controller.create_store("", "x")
    for args in (("list", "", ""), ("new", "s", "p"), ("share", "s", "p", "files"), ("import", "s", "p", "files")):
        assert isinstance(controller.manage_keys(*args), str)
    assert controller.jobs.empty()

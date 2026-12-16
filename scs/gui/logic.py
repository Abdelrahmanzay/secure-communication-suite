"""Logic behind the desktop window, without widgets, so it can be tested.  Owner: Jana Wael

Threading rule: SuiteClient handles one request at a time, so every network
and crypto call runs as a job on one Worker thread. The window reads the
results with after() on the main thread, the only thread allowed to change
widgets.
"""
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from scs.crypto import block_cipher, hashing
from scs.errors import AuthenticationError, DecryptionError, SuiteError
from scs.keys.keystore import KeyStore
from scs.net.client import SuiteClient

BLOCKED = "Blocked messages"  # list entry that collects messages that failed a check


class Worker(threading.Thread):
    """Runs jobs one at a time, like EncryptionWorker. Putting None on jobs stops it."""

    def __init__(self, jobs, results):
        # daemon: a network call that hangs must not keep the program open
        super().__init__(daemon=True)
        self.jobs = jobs
        self.results = results

    def run(self):
        while True:
            job = self.jobs.get()
            if job is None:
                self.jobs.task_done()
                break
            name, function, args = job
            try:
                self.results.put((name, function(*args), None))
            except Exception as error:  # report it; the thread must keep running
                self.results.put((name, None, error))
            self.jobs.task_done()  # lets tests wait with jobs.join()


def describe_error(error):
    """Turn an exception into one plain sentence."""
    if isinstance(error, AuthenticationError):
        return f"Login or identity check failed: {error}"
    if isinstance(error, DecryptionError):
        return "Could not decrypt: wrong key, or the file was changed."
    if isinstance(error, ConnectionRefusedError):
        return "The server refused the connection. Is it running?"
    if isinstance(error, FileNotFoundError):
        return f"File or folder not found: {error.filename}"
    if isinstance(error, OSError):
        return f"Network or file problem: {error.strerror or error}"
    if isinstance(error, (SuiteError, ValueError)):
        return str(error)
    if isinstance(error, NotImplementedError):
        return "This needs a part of the suite that is not finished yet."
    return f"Unexpected error: {error!r}"


def parse_address(text):
    """'127.0.0.1:9461' -> ('127.0.0.1', 9461). Raises ValueError."""
    host, _, port = text.strip().rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("The server address must look like 127.0.0.1:9461.")
    return host, int(port)


@dataclass
class LoginForm:
    server: str
    ca_path: str
    home: str
    username: str
    password: str
    use_certificate: bool = False


@dataclass
class ChatLine:
    who: str
    text: str
    kind: str  # 'mine', 'theirs' or 'blocked'
    when: float = field(default_factory=time.time)


class SuiteController:
    """Everything the window does. Methods that start a job return an error
    text if the input is wrong, or None. poll() returns what has finished."""

    def __init__(self, client_factory=SuiteClient, open_keystore=KeyStore.open,
                 create_keystore=KeyStore.create):
        self.client_factory = client_factory
        self.open_keystore = open_keystore
        self.create_keystore = create_keystore
        self.jobs = queue.Queue()
        self.results = queue.Queue()
        self.worker = Worker(self.jobs, self.results)
        self.worker.start()
        self.client = None  # used only inside jobs, so only by the worker thread
        # Read and changed only on the main thread:
        self.username = None
        self.downloads = None
        self.users = []
        self.conversations = {}
        self.checking = False

    def _start(self, name, function, *args):
        self.jobs.put((name, function, args))

    # ---------------------------------------------------------------- accounts

    def log_in(self, form, register):
        try:
            host, port = parse_address(form.server)
        except ValueError as error:
            return str(error)
        name = form.username.strip()
        if not name or not form.password:
            return "Enter a username and a password."
        self.downloads = Path(form.home) / "downloads"
        self._start("logged_in", self._log_in_job, form, name, host, port, register)
        return None

    def _log_in_job(self, form, name, host, port, register):
        client = self.client_factory(form.home, form.ca_path)
        try:
            client.connect(host, port)
            if register:
                client.register(name, form.password)
            else:
                client.login(name, form.password, form.use_certificate)
        except Exception:
            client.close()  # do not leave a half-open connection behind
            raise
        self.client = client
        return name

    def log_out(self):
        self._start("logged_out", self._close_job)

    def _close_job(self):
        if self.client is not None:
            self.client.close()
            self.client = None

    def stop(self):
        """Close the connection, then stop the worker (window closing)."""
        self._start("logged_out", self._close_job)
        self.jobs.put(None)
        self.worker.join(timeout=2)

    # ---------------------------------------------------------------- chat

    def check_messages(self):
        """Every 2 seconds: new messages and the user list, unless a check is still running."""
        if self.username is None or self.checking:
            return
        self.checking = True
        self._start("checked", self._check_job)

    def _check_job(self):
        lines = []
        for message in self.client.fetch():
            if message.kind == "rejected":
                # The sender of a blocked message cannot be trusted, so it is
                # not filed under any person.
                lines.append((BLOCKED, ChatLine("Unknown sender", message.error, "blocked")))
            elif message.kind == "file":
                saved = self.client.save_file(message, self.downloads)
                text = f"Sent a file, saved to {saved}"
                lines.append((message.sender, ChatLine(message.sender, text, "theirs", message.sent_at)))
            else:
                lines.append((message.sender, ChatLine(message.sender, message.text, "theirs", message.sent_at)))
        return self.client.list_users(), lines

    def select_user(self, name):
        if name != BLOCKED:
            self._start("fingerprint", self._fingerprint_job, name)

    def _fingerprint_job(self, name):
        return name, self.client.fingerprint(name)

    def send_text(self, to, text):
        if not to or to == BLOCKED:
            return "Choose a person to send to."
        if not text.strip():
            return "Type a message first."
        self._start("sent", self._send_text_job, to, text.strip())
        return None

    def _send_text_job(self, to, text):
        self.client.send_message(to, text)
        return to, ChatLine("You", text, "mine")

    def send_file(self, to, path):
        if not to or to == BLOCKED:
            return "Choose a person to send to."
        self._start("sent", self._send_file_job, to, path)
        return None

    def _send_file_job(self, to, path):
        self.client.send_file(to, path)
        return to, ChatLine("You", f"Sent the file {Path(path).name}", "mine")

    # ---------------------------------------------------------------- files tab

    def crypt_file(self, encrypt, store, passphrase, key_name, source, destination):
        """Encrypt or decrypt a file with the newest version of a stored key."""
        if not (store and passphrase and key_name and source and destination):
            return "Fill in the key store, passphrase, key, input file and output file."
        if Path(source).resolve() == Path(destination).resolve():
            return "The output file must be different from the input file."
        self._start("file_done", self._crypt_job, encrypt, store, passphrase, key_name, source, destination)
        return None

    def _crypt_job(self, encrypt, store, passphrase, key_name, source, destination):
        key = self.open_keystore(store, passphrase).get(key_name)
        if encrypt:
            block_cipher.encrypt_file(key, source, destination)
            return f"Encrypted to {destination}"
        block_cipher.decrypt_file(key, source, destination)
        return f"Decrypted to {destination}. The file was not changed."

    # ---------------------------------------------------------------- keys tab

    def create_store(self, store, passphrase):
        if not (store and passphrase):
            return "Choose a file name and a passphrase for the key store."
        self._start("keys", self._keys_job, "create", store, passphrase, "", "")
        return None

    def manage_keys(self, action, store, passphrase, name="", extra=""):
        """action: 'list', 'new', 'rotate', 'delete', 'share' (extra is the
        recipient) or 'import' (extra is the path of the received file)."""
        if not (store and passphrase):
            return "Choose a key store and enter its passphrase."
        if action != "list" and not name:
            return "Enter a key name or choose a key in the list."
        if action == "share" and not extra:
            return "Choose the person to share the key with."
        if action == "import" and not extra:
            return "Choose the key file that you received."
        self._start("keys", self._keys_job, action, store, passphrase, name, extra)
        return None

    def _keys_job(self, action, store_path, passphrase, name, extra):
        """Do one action, then return a message and the keys now in the store."""
        if action == "create":
            store, text = self.create_keystore(store_path, passphrase), "Key store created"
        else:
            store, text = self.open_keystore(store_path, passphrase), "Key store opened"
        if action == "new":
            store.generate_aes(name)
            text = f"Created the key {name}"
        elif action == "rotate":
            text = f"{name} is now at version {store.rotate(name)}"
        elif action == "delete":
            store.delete(name)
            text = f"Deleted the key {name}"
        elif action == "share":
            self.client.share_key(extra, store, name)
            text = f"Sent the key {name} to {extra}"
        elif action == "import":
            self.client.receive_key(extra, store, name)
            text = f"Saved the received key as {name}"
        return text, [store.info(key) for key in store.names()]

    def check_file(self, path, expected):
        """Always compute the SHA-256; also compare it if an expected value is given."""
        if not path:
            return "Choose a file first."
        self._start("hash", self._hash_job, path, expected.strip())
        return None

    def _hash_job(self, path, expected):
        digest = hashing.sha256_file(path)
        matches = hashing.verify_file(path, expected) if expected else None
        return digest, matches

    # ---------------------------------------------------------------- results

    def poll(self):
        """Main thread only: apply finished jobs and return (event, value) pairs."""
        events = []
        while not self.results.empty():
            name, value, error = self.results.get()
            if name == "checked":
                self.checking = False
            if error is not None:
                events.append(("error", describe_error(error)))
            else:
                events.append((name, self._apply(name, value)))
        return events

    def _apply(self, name, value):
        """Update the state kept here; return what the window needs to show."""
        if name == "logged_in":
            self.username, self.users, self.conversations = value, [], {}
        elif name == "logged_out":
            self.username = None
        elif name == "checked":
            users, lines = value
            for contact, line in lines:
                self.conversations.setdefault(contact, []).append(line)
            self.users = sorted(user for user in users if user != self.username)
            if BLOCKED in self.conversations:
                self.users.insert(0, BLOCKED)
            return [contact for contact, _ in lines]
        elif name == "sent":
            contact, line = value
            self.conversations.setdefault(contact, []).append(line)
            return contact
        return value

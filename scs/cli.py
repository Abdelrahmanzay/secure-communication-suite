"""Command line interface.  Owner: Abdelrahman Zayed

Run `python -m scs --help` for the list of commands.
"""
import argparse
import getpass
import logging
import os
import sys
import time
from pathlib import Path

from scs.crypto import block_cipher, hashing
from scs.errors import SuiteError
from scs.keys.keystore import KeyStore
from scs.net.client import SuiteClient
from scs.net.server import DEFAULT_PORT, SERVER_NAME, ChatServer, init_server
from scs.net.tunnel import TunnelClient, TunnelServer


def _password(prompt: str, confirm: bool = False) -> str:
    """SCS_PASSWORD lets scripts run without a prompt."""
    if "SCS_PASSWORD" in os.environ:
        return os.environ["SCS_PASSWORD"]
    password = getpass.getpass(f"{prompt}: ")
    if confirm and getpass.getpass("Repeat it: ") != password:
        raise SuiteError("the two entries do not match")
    return password


def _address(text: str) -> tuple[str, int]:
    host, separator, port = text.rpartition(":")
    if not separator or not port.isdigit() or int(port) > 65535:
        raise argparse.ArgumentTypeError("expected HOST:PORT")
    return host, int(port)


def server_init(args):
    ca = init_server(args.data, _password("New server passphrase", confirm=True))
    print(f"Server ready. Give {ca} to every client.")


def server_run(args):
    server = ChatServer(args.data, _password("Server passphrase"), args.host, args.port)
    print("Listening on {}:{}, press Ctrl+C to stop".format(*server.address))
    server.serve_forever()


def _client(args) -> SuiteClient:
    client = SuiteClient(args.home, args.ca)
    client.connect(*args.server)
    return client


def _logged_in(args) -> SuiteClient:
    client = _client(args)
    try:
        client.login(args.user, _password(f"Password for {args.user}"), args.certificate)
    except BaseException:
        client.close()
        raise
    return client


def register(args):
    password = _password(f"New password for {args.user}", confirm=True)
    with _client(args) as client:
        client.register(args.user, password)
        print(f"Registered {args.user}. Your fingerprint:\n{client.fingerprint(args.user)}")


def users(args):
    with _logged_in(args) as client:
        print("\n".join(client.list_users()))


def show_fingerprint(args):
    with _logged_in(args) as client:
        print(client.fingerprint(args.contact))


def send(args):
    with _logged_in(args) as client:
        if args.file:
            client.send_file(args.to, args.file)
        else:
            client.send_message(args.to, args.text)
        print("Sent")


def inbox(args):
    with _logged_in(args) as client:
        messages = client.fetch()
        if not messages:
            print("No new messages")
        for message in messages:
            if message.kind == "rejected":
                print(f"[blocked] {message.error}")
                continue
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(message.sent_at))
            if message.kind == "file":
                saved = client.save_file(message, args.save_to)
                print(f"[{when}] {message.sender} sent a file, saved to {saved}")
            else:
                print(f"[{when}] {message.sender}: {message.text}")


def share_key(args):
    store = KeyStore.open(args.store, _password("Key store passphrase"))
    with _logged_in(args) as client:
        client.share_key(args.to, store, args.name)
        print(f"Sent the key {args.name} to {args.to}")


def receive_key(args):
    store = KeyStore.open(args.store, _password("Key store passphrase"))
    with _logged_in(args) as client:
        client.receive_key(args.path, store, args.name)
        print(f"Saved the key as {args.name}")


def tunnel_server(args):
    store = KeyStore.open(Path(args.data) / "server.keystore", _password("Server passphrase"))
    cert = (Path(args.data) / "server.pem").read_bytes()
    tunnel = TunnelServer(store.get("server"), cert, args.target, *args.listen)
    print("Tunnel listening on {}:{}".format(*tunnel.address))
    tunnel.serve_forever()


def tunnel_client(args):
    ca = Path(args.ca).read_bytes()
    tunnel = TunnelClient(ca, SERVER_NAME, args.remote, *args.listen)
    print("Connect your application to {}:{}".format(*tunnel.address))
    tunnel.serve_forever()


def keys(args):
    path = Path(args.store)
    if args.action == "create":
        KeyStore.create(path, _password("New key store passphrase", confirm=True))
        print(f"Created {path}")
        return
    store = KeyStore.open(path, _password("Key store passphrase"))
    if args.action == "list":
        for name in store.names():
            info = store.info(name)
            print(f"{name}  {info['kind']}  version {info['version']}")
        return
    if not args.name:
        raise SuiteError("give a key name")
    if args.action == "new":
        store.generate_aes(args.name)
        print(f"Added AES key {args.name}")
    elif args.action == "rotate":
        print(f"{args.name} is now at version {store.rotate(args.name)}")
    elif args.action == "delete":
        store.delete(args.name)
        print(f"Deleted {args.name}")


def crypt_file(args):
    store = KeyStore.open(args.store, _password("Key store passphrase"))
    if args.command == "encrypt-file":
        key = store.get(args.key)
        block_cipher.encrypt_file(key, args.source, args.destination)
        print(f"Encrypted with {args.key} version {store.info(args.key)['version']}")
    else:
        key = store.get(args.key, args.key_version)
        block_cipher.decrypt_file(key, args.source, args.destination)
        print("Decrypted")


def hash_file(args):
    if args.check:
        matches = hashing.verify_file(args.path, args.check)
        print("Match" if matches else "DOES NOT MATCH")
        return 0 if matches else 1
    print(hashing.sha256_file(args.path))
    return 0


def gui(_args):
    from scs.gui.app import main as run_gui

    run_gui()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scs", description="Secure Communication Suite")
    parser.add_argument("-v", "--verbose", action="store_true", help="show the server log")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, function, text, parents=()):
        sub = commands.add_parser(name, help=text, parents=parents)
        sub.set_defaults(function=function)
        return sub

    connection = argparse.ArgumentParser(add_help=False)
    connection.add_argument("--user", required=True)
    connection.add_argument("--server", type=_address, default=("127.0.0.1", DEFAULT_PORT),
                            metavar="HOST:PORT")
    connection.add_argument("--home", default="client_data", help="folder with your keys")
    connection.add_argument("--ca", required=True, help="path of the server's ca.pem")
    connection.add_argument("--certificate", action="store_true",
                            help="log in with your certificate instead of sending the password")

    for name, function, text in (
        ("server-init", server_init, "create the server's keys and certificates"),
        ("server-run", server_run, "start the chat server"),
        ("tunnel-server", tunnel_server, "protect a TCP service with the secure channel"),
    ):
        sub = command(name, function, text)
        sub.add_argument("--data", default="server_data", help="server folder")
        if name == "server-run":
            sub.add_argument("--host", default="127.0.0.1")
            sub.add_argument("--port", type=int, default=DEFAULT_PORT)
        if name == "tunnel-server":
            sub.add_argument("--listen", type=_address, required=True, metavar="HOST:PORT")
            sub.add_argument("--target", type=_address, required=True, metavar="HOST:PORT")

    sub = command("tunnel-client", tunnel_client, "connect to a protected TCP service")
    sub.add_argument("--listen", type=_address, required=True, metavar="HOST:PORT")
    sub.add_argument("--remote", type=_address, required=True, metavar="HOST:PORT")
    sub.add_argument("--ca", required=True)

    command("register", register, "create an account", [connection])
    command("users", users, "list the accounts", [connection])
    sub = command("fingerprint", show_fingerprint, "show a contact's key fingerprint", [connection])
    sub.add_argument("contact")
    sub = command("send", send, "send a message or a file", [connection])
    sub.add_argument("to")
    content = sub.add_mutually_exclusive_group(required=True)
    content.add_argument("text", nargs="?")
    content.add_argument("--file")
    sub = command("inbox", inbox, "read waiting messages", [connection])
    sub.add_argument("--save-to", default="downloads")

    sub = command("share-key", share_key, "send an AES key from your key store", [connection])
    sub.add_argument("to")
    sub.add_argument("name", help="key name in your store")
    sub.add_argument("--store", default="my.keystore")
    sub = command("receive-key", receive_key, "save a key that someone shared with you", [connection])
    sub.add_argument("path", help="the .sealedkey file from your inbox")
    sub.add_argument("name", help="name for the key in your store")
    sub.add_argument("--store", default="my.keystore")

    sub = command("keys", keys, "manage a key store")
    sub.add_argument("action", choices=["create", "list", "new", "rotate", "delete"])
    sub.add_argument("name", nargs="?")
    sub.add_argument("--store", default="my.keystore")
    for name, text in (("encrypt-file", "encrypt a file"), ("decrypt-file", "decrypt a file")):
        sub = command(name, crypt_file, text)
        sub.add_argument("source")
        sub.add_argument("destination")
        sub.add_argument("--key", required=True, help="key name in the store")
        sub.add_argument("--store", default="my.keystore")
        if name == "decrypt-file":
            sub.add_argument("--key-version", type=int, help="older key version")
    sub = command("hash", hash_file, "print or check a file's SHA-256")
    sub.add_argument("path")
    sub.add_argument("--check", metavar="SHA256")
    command("gui", gui, "open the desktop window")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.ERROR, format="%(asctime)s %(message)s"
    )
    try:
        return args.function(args) or 0
    except KeyboardInterrupt:
        return 130
    except NotImplementedError:
        print("Error: this command needs a module that is not finished yet", file=sys.stderr)
    except (SuiteError, OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
    return 1

"""Secure tunnel for an existing TCP service.  Owner: Abdelrahman Zayed

    browser -> TunnelClient ==== encrypted channel ==== TunnelServer -> web server

The service itself is not modified. TunnelServer runs next to it, TunnelClient
runs on the user's computer, and everything between them goes through the secure
channel.
"""
import logging
import socket
import threading

from scs.errors import SuiteError
from scs.net.channel import client_handshake, server_handshake

log = logging.getLogger("scs.tunnel")

# Every record has a fixed cost (nonce, tag, cipher setup), so large reads are
# much faster. recv() still returns at once with whatever has arrived.
READ_SIZE = 256 * 1024


def _to_channel(plain, channel) -> None:
    try:
        while data := plain.recv(READ_SIZE):
            channel.send(data)
        channel.finish_sending()
    except (OSError, SuiteError):
        channel.abort()


def _to_plain(channel, plain) -> None:
    try:
        while (data := channel.recv()) is not None:
            plain.sendall(data)
        plain.shutdown(socket.SHUT_WR)
    except (OSError, SuiteError):
        channel.abort()
        try:
            plain.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _join(plain, channel) -> None:
    sender = threading.Thread(target=_to_channel, args=(plain, channel), daemon=True)
    sender.start()
    _to_plain(channel, plain)
    sender.join()
    plain.close()
    channel.abort()


class _Listener:
    def __init__(self, host: str, port: int):
        self._listener = socket.create_server((host, port))
        self.address = self._listener.getsockname()[:2]

    def serve_forever(self) -> None:
        while True:
            try:
                sock, _peer = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._run, args=(sock,), daemon=True).start()

    def start(self) -> None:
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self) -> None:
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._listener.close()

    def _run(self, sock) -> None:
        try:
            self._handle(sock)
        except (OSError, SuiteError) as error:
            log.warning("tunnel connection failed: %s", error)
        finally:
            sock.close()

    def _handle(self, sock) -> None:
        raise NotImplementedError


class TunnelServer(_Listener):
    """Accepts secure connections and forwards them to `target` (host, port)."""

    def __init__(self, private_pem: bytes, cert_pem: bytes, target, host="127.0.0.1", port=0):
        super().__init__(host, port)
        self._private, self._cert, self._target = private_pem, cert_pem, target

    def _handle(self, sock) -> None:
        channel = server_handshake(sock, self._private, self._cert)
        try:
            plain = socket.create_connection(self._target, timeout=10)
        except OSError:
            channel.close()
            raise
        plain.settimeout(None)
        _join(plain, channel)


class TunnelClient(_Listener):
    """Listens on the local computer and forwards to a TunnelServer at `remote`."""

    def __init__(self, ca_cert_pem: bytes, server_name: str, remote, host="127.0.0.1", port=0):
        super().__init__(host, port)
        self._ca, self._name, self._remote = ca_cert_pem, server_name, remote

    def _handle(self, sock) -> None:
        with socket.create_connection(self._remote, timeout=10) as remote:
            _join(sock, client_handshake(remote, self._ca, self._name))

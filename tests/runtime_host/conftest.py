from __future__ import annotations

from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import socket
import socketserver
import threading

import pytest


@pytest.fixture
def http_loopback(monkeypatch: pytest.MonkeyPatch):
    """Use loopback TCP, or carry the same HTTP framing over socketpair in a bind-denied sandbox."""
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", 0))
            can_bind = True
        except PermissionError:
            can_bind = False

    @contextmanager
    def start(factory):
        if can_bind:
            with factory() as server:
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    yield server.server_address[1]
                finally:
                    server.shutdown()
                    worker.join(timeout=5)
            return

        with monkeypatch.context() as patch:
            patch.setattr(socketserver.TCPServer, "server_bind", lambda _server: None)
            patch.setattr(socketserver.TCPServer, "server_activate", lambda _server: None)
            with factory() as server:
                assert isinstance(server, ThreadingHTTPServer)
                workers = []

                def connect(client):
                    assert client.host == "127.0.0.1" and client.port == 18080
                    client.sock, peer = socket.socketpair()
                    client.sock.settimeout(5)
                    worker = threading.Thread(
                        target=server.process_request_thread, args=(peer, ("127.0.0.1", 0)), daemon=True,
                    )
                    worker.start()
                    workers.append(worker)

                patch.setattr(HTTPConnection, "connect", connect)
                try:
                    yield 18080
                finally:
                    for worker in workers:
                        worker.join(timeout=5)
                        assert not worker.is_alive()

    return start

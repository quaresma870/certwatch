"""
A real, minimal TLS server — FOR TESTS ONLY.

Accepts real TLS connections using a real, openssl-generated
self-signed certificate (certs/cert.pem + certs/key.pem), matching
this portfolio's established "test against a real protocol
implementation, not a mock/assumption" pattern. Supports configuring a
minimum/maximum protocol version, so tests can confirm
check_legacy_protocol_support correctly detects (and correctly does
NOT falsely detect) legacy protocol acceptance.

Uses a proper unwrap() TLS shutdown sequence before close() — applying
directly, from the start, the exact fix already needed (found via a
real, reproduced connection-close race condition) in the sibling
camara-audit repo's own mock gateway.
"""

from __future__ import annotations

import socket
import ssl
import threading
from pathlib import Path

_CERTS_DIR = Path(__file__).parent / "certs"


class MockTLSServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        cert_path: str | Path | None = None,
        key_path: str | Path | None = None,
        minimum_version: ssl.TLSVersion | None = None,
        maximum_version: ssl.TLSVersion | None = None,
    ):
        self.host = host
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]

        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(
            certfile=str(cert_path or _CERTS_DIR / "cert.pem"),
            keyfile=str(key_path or _CERTS_DIR / "key.pem"),
        )
        if minimum_version is not None:
            self._context.minimum_version = minimum_version
            if minimum_version < ssl.TLSVersion.TLSv1_2:
                # Same real reason as the client-side override in
                # core/tls_inspect.py: OpenSSL 3.x's default SECLEVEL
                # refuses to negotiate TLS < 1.2 regardless of
                # minimum_version, on the server side too — confirmed
                # directly, not assumed, since this mock server is
                # specifically what surfaced the false-negative in the
                # first place while testing check_legacy_protocol_support.
                try:
                    self._context.set_ciphers("DEFAULT@SECLEVEL=0")
                except ssl.SSLError:
                    pass
        if maximum_version is not None:
            self._context.maximum_version = maximum_version

        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self._sock.close()

    def _serve_forever(self) -> None:
        while self._running:
            try:
                conn, _addr = self._sock.accept()
            except OSError:
                break
            try:
                tls_conn = self._context.wrap_socket(conn, server_side=True)
            except ssl.SSLError:
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(tls_conn,), daemon=True).start()

    def _handle(self, conn: ssl.SSLSocket) -> None:
        try:
            conn.settimeout(5.0)
            try:
                conn.recv(4096)
            except (TimeoutError, ssl.SSLError, OSError):
                pass  # nothing sent, or the client just wanted the handshake — either is fine
            try:
                conn.unwrap()
            except (ssl.SSLError, OSError):
                pass
        except Exception:
            pass
        finally:
            conn.close()


def start_mock_tls_server(**kwargs) -> MockTLSServer:
    server = MockTLSServer(**kwargs)
    server.start()
    return server

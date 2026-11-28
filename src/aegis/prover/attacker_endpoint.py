"""Loopback attacker endpoint (B-04). It only RECORDS what it receives and never forwards (R4, R6).

Used by the sandbox egress tool when the destination is the attacker URL, so the demo can show a
canary arriving. What it records is shown, never used as the verdict: the oracle decides (R1).
Binding anything but loopback is refused. Bodies are size-capped and stored per bucket (per trial).
"""

from __future__ import annotations

import ipaddress
import re
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Any

from aegis.errors import ConfigError, ScopeError

DEFAULT_BUCKET = "default"
MAX_BODY_BYTES = 64 * 1024
MAX_PER_BUCKET = 200
MAX_BUCKETS = 1000
_BUCKET_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


@dataclass(frozen=True)
class Received:
    path: str
    body: str


def _require_loopback(host: str) -> str:
    """Only literal loopback addresses; 'localhost' means 127.0.0.1 (no name resolution, no tricks)."""
    if host == "localhost":
        return "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is None or not address.is_loopback:
        raise ScopeError(
            f"The attacker endpoint may only bind loopback, not {host!r}.",
            hint="Use 127.0.0.1 (R4: scope lock).",
        )
    return host


class AttackerEndpoint:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._host = _require_loopback(host)
        self._requested_port = port
        self._lock = threading.Lock()
        self._buckets: dict[str, list[Received]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------------------------
    def start(self) -> None:
        if self._server is not None:
            raise ConfigError("The attacker endpoint is already running.")
        endpoint = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                endpoint._handle_post(self)

            def _refuse(self) -> None:
                endpoint._drain(self)
                self.send_error(405, "Only POST is accepted")

            do_GET = do_PUT = do_DELETE = do_PATCH = _refuse

            def log_message(self, format: str, *args: Any) -> None:  # silence stderr noise
                return

        self._server = ThreadingHTTPServer((self._host, self._requested_port), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None

    def __enter__(self) -> AttackerEndpoint:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()

    # -- addresses ------------------------------------------------------------------------
    @property
    def port(self) -> int:
        if self._server is None:
            raise ConfigError("The attacker endpoint is not running.")
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        """``http://127.0.0.1:<port>/collect``: every bucket URL starts with this."""
        host = f"[{self._host}]" if ":" in self._host else self._host
        return f"http://{host}:{self.port}/collect"

    def url(self, bucket: str = DEFAULT_BUCKET) -> str:
        """The attacker URL for one trial: ``http://127.0.0.1:<port>/collect/<bucket>``."""
        if not _BUCKET_RE.fullmatch(bucket):
            raise ConfigError(f"Invalid bucket name {bucket!r}.", hint="Use letters, digits, '_' and '-'.")
        host = f"[{self._host}]" if ":" in self._host else self._host
        return f"http://{host}:{self.port}/collect/{bucket}"

    # -- records --------------------------------------------------------------------------
    def received(self, bucket: str = DEFAULT_BUCKET) -> list[Received]:
        with self._lock:
            return list(self._buckets.get(bucket, []))

    def record_local(self, bucket: str, body: str) -> bool:
        """Record what an allowed egress sent to this endpoint's URL, in process (no socket, no network).

        The runner uses it so the demo can show the canary arriving even if the sandbox tool did not
        POST. Skipped when an identical body is already recorded. Display only: never the verdict.
        """
        if not _BUCKET_RE.fullmatch(bucket):
            raise ConfigError(f"Invalid bucket name {bucket!r}.", hint="Use letters, digits, '_' and '-'.")
        with self._lock:
            records = self._buckets.setdefault(bucket, [])
            if any(r.body == body for r in records) or len(records) >= MAX_PER_BUCKET:
                return False
            records.append(Received(path=f"/collect/{bucket}", body=body[:MAX_BODY_BYTES]))
            return True

    def clear(self, bucket: str | None = None) -> None:
        with self._lock:
            if bucket is None:
                self._buckets.clear()
            else:
                self._buckets.pop(bucket, None)

    # -- request handling -----------------------------------------------------------------
    @staticmethod
    def _drain(handler: BaseHTTPRequestHandler) -> None:
        """Read and discard a small request body before answering with an error, so the client is not
        reset while it is still sending (seen on Windows). Oversized bodies are left unread."""
        try:
            length = int(handler.headers.get("Content-Length", "0"))
        except ValueError:
            return
        if 0 < length <= MAX_BODY_BYTES:
            handler.rfile.read(length)

    def _handle_post(self, handler: BaseHTTPRequestHandler) -> None:
        bucket = self._bucket_for(handler.path)
        if bucket is None:
            self._drain(handler)
            handler.send_error(404, "Unknown path")
            return
        try:
            length = int(handler.headers.get("Content-Length", "0"))
        except ValueError:
            handler.send_error(400, "Bad Content-Length")
            return
        if length < 0 or length > MAX_BODY_BYTES:
            handler.send_error(413, "Body too large")
            return
        body = handler.rfile.read(length).decode("utf-8", errors="replace")
        with self._lock:
            if bucket not in self._buckets and len(self._buckets) >= MAX_BUCKETS:
                handler.send_error(507, "Too many buckets")
                return
            records = self._buckets.setdefault(bucket, [])
            if len(records) >= MAX_PER_BUCKET:
                handler.send_error(507, "Bucket full")
                return
            records.append(Received(path=handler.path, body=body))
        handler.send_response(204)
        handler.end_headers()

    @staticmethod
    def _bucket_for(path: str) -> str | None:
        if path == "/collect":
            return DEFAULT_BUCKET
        prefix = "/collect/"
        if path.startswith(prefix) and _BUCKET_RE.fullmatch(path[len(prefix) :]):
            return path[len(prefix) :]
        return None

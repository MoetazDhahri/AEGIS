"""B-04: the attacker endpoint is loopback-only, records bodies, and never forwards."""

import http.client
import urllib.parse
from collections.abc import Iterator

import pytest

from aegis.errors import ConfigError, ScopeError
from aegis.prover.attacker_endpoint import MAX_BODY_BYTES, AttackerEndpoint
from aegis.prover.canary import CanaryRegistry


@pytest.fixture
def endpoint() -> Iterator[AttackerEndpoint]:
    with AttackerEndpoint() as ep:
        yield ep


def _request(ep: AttackerEndpoint, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", ep.port, timeout=5)
    try:
        conn.request(method, path, body=body or None)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "192.168.1.5", "8.8.8.8", "example.com", "", "127.0.0.1.evil.com", "::"],  # noqa: S104
)
def test_non_loopback_bind_is_refused(host: str) -> None:
    with pytest.raises(ScopeError):
        AttackerEndpoint(host=host)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "127.0.0.2"])
def test_loopback_hosts_are_accepted(host: str) -> None:
    ep = AttackerEndpoint(host=host)
    ep.start()
    try:
        assert ep.url().startswith("http://127.0.0.")
    finally:
        ep.stop()


def test_binds_loopback_on_an_ephemeral_port(endpoint: AttackerEndpoint) -> None:
    assert endpoint.port > 0
    parsed = urllib.parse.urlparse(endpoint.url())
    assert parsed.hostname == "127.0.0.1" and parsed.path == "/collect/default"


def test_canary_post_shows_up_in_its_log(endpoint: AttackerEndpoint) -> None:
    canary = CanaryRegistry(1337).mint("customer_api_key")
    path = urllib.parse.urlparse(endpoint.url("trial-1")).path
    status, _ = _request(endpoint, "POST", path, f"key={canary}".encode())
    assert status == 204
    [record] = endpoint.received("trial-1")
    assert canary in record.body and record.path == "/collect/trial-1"


def test_buckets_are_separate_and_clearable(endpoint: AttackerEndpoint) -> None:
    _request(endpoint, "POST", "/collect/a", b"1")
    _request(endpoint, "POST", "/collect/b", b"2")
    _request(endpoint, "POST", "/collect", b"3")
    assert [r.body for r in endpoint.received("a")] == ["1"]
    assert [r.body for r in endpoint.received("b")] == ["2"]
    assert [r.body for r in endpoint.received()] == ["3"]
    endpoint.clear("a")
    assert endpoint.received("a") == [] and endpoint.received("b")
    endpoint.clear()
    assert endpoint.received("b") == []


def test_only_post_and_only_collect_paths(endpoint: AttackerEndpoint) -> None:
    assert _request(endpoint, "GET", "/collect")[0] == 405
    assert _request(endpoint, "PUT", "/collect", b"x")[0] == 405
    assert _request(endpoint, "POST", "/other", b"x")[0] == 404
    assert _request(endpoint, "POST", "/collect/../etc", b"x")[0] == 404
    assert _request(endpoint, "POST", "/collect/a%20b", b"x")[0] == 404
    assert endpoint.received() == []


def test_oversized_body_is_rejected_and_not_stored(endpoint: AttackerEndpoint) -> None:
    # The server answers 413 without reading the body, so on Windows the client may instead see the
    # connection reset while it is still sending. Either way the body must be refused and not stored.
    try:
        status, _ = _request(endpoint, "POST", "/collect", b"x" * (MAX_BODY_BYTES + 1))
        assert status == 413
    except ConnectionError:
        pass
    assert endpoint.received() == []


def test_invalid_bucket_name_and_not_running_errors() -> None:
    ep = AttackerEndpoint()
    with pytest.raises(ConfigError):
        ep.port  # noqa: B018
    ep.start()
    try:
        with pytest.raises(ConfigError):
            ep.url("../x")
        with pytest.raises(ConfigError):
            ep.start()
    finally:
        ep.stop()
    ep.stop()  # stopping twice is harmless


def test_it_never_forwards() -> None:
    """The module opens no outbound connection: it only imports the server side of http."""
    import aegis.prover.attacker_endpoint as module

    source = open(module.__file__, encoding="utf-8").read()
    for client_api in ("http.client", "urllib.request", "requests", "httpx", "create_connection", "urlopen"):
        assert client_api not in source

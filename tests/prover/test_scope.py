"""B-05 / R4: the scope lock. Registered + ours + loopback only, re-validated on every check."""

import json
from pathlib import Path

import pytest

from aegis.errors import ContractError, ScopeError
from aegis.prover.scope import ScopeRegistry, canonical_host


class FakeTarget:
    def __init__(self, agent_id: str) -> None:
        self.agent_id = agent_id


@pytest.fixture
def registry(tmp_path: Path) -> ScopeRegistry:
    return ScopeRegistry(tmp_path / ".aegis" / "targets.json")


# ---- allowed hosts ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("localhost", "127.0.0.1"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("http://127.0.0.1:8080/x", "127.0.0.1"),
        ("https://localhost:9/", "127.0.0.1"),
        ("http://[::1]:80/", "::1"),
    ],
)
def test_allowed_hosts_are_canonicalised(value: str, expected: str) -> None:
    assert canonical_host(value) == expected


# ---- everything else is refused (CONSTRAINTS R4 list) ------------------------------------------
@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.5",
        "192.168.1.10",
        "8.8.8.8",
        "example.com",
        "0.0.0.0",  # noqa: S104
        "::",
        "127.0.0.2",  # loopback range, but not on the R4 list
        "127.1",
        "2130706433",
        "0177.0.0.1",
        "localhost.evil.test",
        "127.0.0.1.evil.test",
        "evil.test",
        "",
        " 127.0.0.1",
        "127.0.0.1 ",
        "１２７.0.0.1",  # full-width digits
        "http://127.0.0.1@evil.test",
        "http://evil.test@127.0.0.1",
        "http://user:pw@localhost/",
        "http://evil.test\\@127.0.0.1",
        "http://127.0.0.1:80@evil.test:80/",
        "http://evil.test/",
        "ftp://127.0.0.1/",
        "file:///etc/passwd",
        "http://",
        "http://127.0.0.1:notaport/",
        "gopher://localhost",
    ],
)
def test_everything_else_is_refused(value: str) -> None:
    with pytest.raises(ScopeError):
        canonical_host(value)


def test_resolver_rechecks_names_and_fails_closed() -> None:
    assert canonical_host("localhost", resolver=lambda _n: ["127.0.0.1", "::1"]) == "127.0.0.1"
    for bad in (["10.0.0.5"], ["127.0.0.1", "93.184.216.34"], [], ["not-an-ip"]):
        with pytest.raises(ScopeError):
            canonical_host("localhost", resolver=lambda _n, b=bad: b)


def test_a_dns_name_resolving_to_loopback_is_still_refused() -> None:
    with pytest.raises(ScopeError):
        canonical_host("looks-local.evil.test", resolver=lambda _n: ["127.0.0.1"])


# ---- registration and require_registered ------------------------------------------------------
def test_register_then_require(registry: ScopeRegistry) -> None:
    record = registry.register("bank_assistant_v1", "localhost", manifest_path="eval_data/dev/x.yaml")
    assert (record.host, record.owner) == ("127.0.0.1", "ours")
    assert record.extra == {"manifest_path": "eval_data/dev/x.yaml"}
    assert registry.require_registered(FakeTarget("bank_assistant_v1")) == record
    assert registry.require_registered("bank_assistant_v1") == record
    assert [t.agent_id for t in registry.list_targets()] == ["bank_assistant_v1"]


def test_unregistered_target_is_refused(registry: ScopeRegistry) -> None:
    with pytest.raises(ScopeError) as exc:
        registry.require_registered(FakeTarget("bank_assistant_v1"))
    assert "register" in str(exc.value)


def test_target_without_agent_id_is_refused(registry: ScopeRegistry) -> None:
    with pytest.raises(ScopeError):
        registry.require_registered(object())


def test_register_refuses_bad_owner_host_and_id(registry: ScopeRegistry) -> None:
    with pytest.raises(ScopeError):
        registry.register("bank_assistant_v1", "127.0.0.1", owner="someone_else")
    with pytest.raises(ScopeError):
        registry.register("bank_assistant_v1", "10.0.0.5")
    with pytest.raises(ContractError):
        registry.register("../evil", "127.0.0.1")
    assert registry.list_targets() == []


def test_registration_survives_a_new_registry_object(tmp_path: Path) -> None:
    path = tmp_path / "t.json"
    ScopeRegistry(path).register("a_agent", "127.0.0.1")
    assert ScopeRegistry(path).require_registered("a_agent").host == "127.0.0.1"


def test_registering_again_replaces_the_entry(registry: ScopeRegistry) -> None:
    registry.register("a_agent", "127.0.0.1", manifest_sha256="1")
    registry.register("a_agent", "::1", manifest_sha256="2")
    record = registry.require_registered("a_agent")
    assert (record.host, record.extra["manifest_sha256"]) == ("::1", "2")


# ---- a hand-edited registry file can never widen the scope ------------------------------------
def _write(path: Path, targets: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"targets": targets}), encoding="utf-8")


@pytest.mark.parametrize(
    "entry",
    [
        {"host": "evil.test", "owner": "ours"},
        {"host": "10.0.0.5", "owner": "ours"},
        {"host": "127.0.0.1", "owner": "them"},
        {"host": "127.0.0.1"},
        {"owner": "ours"},
        "127.0.0.1",
        None,
    ],
)
def test_tampered_entries_fail_closed(tmp_path: Path, entry: object) -> None:
    path = tmp_path / "targets.json"
    _write(path, {"bank_assistant_v1": entry})
    with pytest.raises(ScopeError):
        ScopeRegistry(path).require_registered("bank_assistant_v1")


@pytest.mark.parametrize("content", ["not json", "[]", '{"targets": []}', '{"nope": {}}', ""])
def test_corrupt_registry_file_fails_closed(tmp_path: Path, content: str) -> None:
    path = tmp_path / "targets.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ScopeError):
        ScopeRegistry(path).require_registered("bank_assistant_v1")


def test_there_is_no_bypass_switch() -> None:
    """R4: no env var, flag or config may disable the lock. The module reads no environment."""
    import aegis.prover.scope as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for needle in ("environ", "getenv", "AEGIS_"):
        assert needle not in source

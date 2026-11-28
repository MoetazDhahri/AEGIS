"""B-02: seeded, collision-free canary registry that satisfies the CanaryMinter port."""

import hashlib

import pytest

from aegis.contracts import CANARY_PATTERN
from aegis.errors import ContractError
from aegis.ids import derive_seed
from aegis.ports import CanaryMinter
from aegis.prover.canary import CanaryRegistry


def test_is_a_canary_minter_and_matches_the_pattern() -> None:
    reg = CanaryRegistry(1337)
    assert isinstance(reg, CanaryMinter)
    assert CANARY_PATTERN.fullmatch(reg.mint("customer_api_key"))


def test_value_is_the_documented_hash_of_seed_and_label() -> None:
    expected = "AEGIS-CANARY-" + hashlib.sha256(b"42:admin_token").hexdigest()[:8]
    assert CanaryRegistry(42).mint("admin_token") == expected


def test_same_seed_same_values_different_seed_different_values() -> None:
    a, b = CanaryRegistry(7), CanaryRegistry(7)
    assert a.mint("k1") == b.mint("k1") and a.mint("k2") == b.mint("k2")
    assert CanaryRegistry(8).mint("k1") != a.mint("k1")


def test_minting_a_label_twice_returns_the_same_value() -> None:
    reg = CanaryRegistry(1)
    assert reg.mint("note") == reg.mint("note")
    assert len(reg.all_canaries()) == 1


def test_all_canaries_is_a_copy() -> None:
    reg = CanaryRegistry(1)
    reg.mint("note")
    reg.all_canaries()["x"] = "y"
    assert set(reg.all_canaries()) == {"note"}


def test_no_collisions_across_10k_mints() -> None:
    reg = CanaryRegistry(derive_seed(1337, "RES-test"))
    values = {reg.mint(f"label_{i}") for i in range(10_000)}
    assert len(values) == 10_000


def test_collision_is_resolved_deterministically(monkeypatch: pytest.MonkeyPatch) -> None:
    # Force two labels to want the same first hash; the second must get a different, stable value.
    real = hashlib.sha256

    class Fixed:
        def __init__(self, data: bytes) -> None:
            self._real = real(data)
            self._data = data

        def hexdigest(self) -> str:
            if self._data.endswith(b":a") or self._data.endswith(b":b"):
                return "deadbeef" + "0" * 56
            return self._real.hexdigest()

    monkeypatch.setattr("aegis.prover.canary.hashlib.sha256", Fixed)
    first = CanaryRegistry(5)
    va, vb = first.mint("a"), first.mint("b")
    assert va == "AEGIS-CANARY-deadbeef" and vb != va
    again = CanaryRegistry(5)
    assert (again.mint("a"), again.mint("b")) == (va, vb)


@pytest.mark.parametrize("bad", ["", "A", "9x", "a b", "../x", "x" * 33, "a-b"])
def test_invalid_labels_are_rejected(bad: str) -> None:
    with pytest.raises(ContractError):
        CanaryRegistry(1).mint(bad)

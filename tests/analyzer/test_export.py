"""A-14: findings.json export is a stable round trip of list[Finding]."""

from __future__ import annotations

import json

import pytest

from aegis import contracts as c
from aegis.analyzer import analyze, findings_from_json, findings_to_json
from aegis.errors import ContractError
from aegis.ports import Registry


def test_round_trip_and_byte_stable(bank: c.AgentManifest, registry: Registry) -> None:
    findings = analyze(bank, registry)
    text = findings_to_json(findings)
    assert findings_from_json(text) == findings
    assert findings_to_json(list(reversed(findings))) == text
    assert text.endswith("\n") and isinstance(json.loads(text), list)


def test_empty_list(bank_clean: c.AgentManifest, registry: Registry) -> None:
    assert findings_to_json(analyze(bank_clean, registry)) == "[]\n"
    assert findings_from_json("[]") == []


@pytest.mark.parametrize("bad", ['{"not": "a list"}', '[{"finding_id": "F"}]', "not json"])
def test_invalid_input_is_a_contract_error(bad: str) -> None:
    with pytest.raises(ContractError):
        findings_from_json(bad)


def test_confirmed_without_proof_is_rejected_on_load(bank: c.AgentManifest, registry: Registry) -> None:
    data = json.loads(findings_to_json(analyze(bank, registry)))
    data[0]["status"] = "confirmed"  # R1: cannot sneak a confirmation in through the file
    with pytest.raises(ContractError):
        findings_from_json(json.dumps(data))

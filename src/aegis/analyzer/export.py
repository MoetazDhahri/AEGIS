"""Static export for the Prover (A-14): ``list[Finding]`` <-> stable JSON text (``findings.json``).

The schema is exactly ``list[contracts.Finding]`` (frozen contract), sorted by finding id, keys sorted,
two-space indent, trailing newline: the same findings always give byte-identical text. Writing the file is
the caller's job (CLI / pipeline), so this module stays free of I/O.
"""

from __future__ import annotations

import json

from pydantic import TypeAdapter, ValidationError

from aegis.contracts import Finding
from aegis.errors import ContractError

_ADAPTER = TypeAdapter(list[Finding])


def findings_to_json(findings: list[Finding]) -> str:
    data = _ADAPTER.dump_python(sorted(findings, key=lambda f: f.finding_id), mode="json")
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def findings_from_json(text: str) -> list[Finding]:
    try:
        return _ADAPTER.validate_json(text)
    except ValidationError as exc:
        err = exc.errors()[0]
        where = ".".join(str(p) for p in err["loc"]) or "(top level)"
        raise ContractError(f"findings.json is not a valid list of findings: {where}: {err['msg']}") from exc

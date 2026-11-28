# Contract change log

Every change to `src/aegis/contracts.py` or `src/aegis/ports.py` is recorded here (CLAUDE.md §5).
`tests/test_architecture.py::test_contract_hash` compares the current file hashes with the **last** line of the table below. After a legitimate change: update the code, update `docs/CONTRACTS.md`, then update the hash line in the same commit. Compute hashes with:

```powershell
python scripts/contract_hash.py
```

| Date | Schema | What changed | Why | Roles that acked | contracts.py sha256 | ports.py sha256 |
|---|---|---|---|---|---|---|
| 2026-11-28 | 1.0.0 | Initial DRAFT | scaffold from concept PDF | pending (A / B / C) | PENDING | PENDING |
| 2026-11-28 | 1.0.0 | DRAFT rev 2 (pre-freeze, additive): `contracts.tool_definition_hash()`; `ToolGateway.authorize(..., *, definition_hash=None)`; id prefixes `PR-`, `RES-` documented | class-5 tool pinning needs the presented definition at call time; ids needed one unambiguous format | pending (A / B / C) | PENDING | PENDING |

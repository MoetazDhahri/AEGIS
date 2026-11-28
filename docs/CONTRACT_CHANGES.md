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
| 2026-11-28 | 1.0.0 | **FROZEN at gate G0.** No code change in this row: the current hashes are recorded and `test_contract_hash` now enforces them | Phase 0 closed; the submission's contracts must not move silently. Any later change (including PC-001) needs a `SCHEMA_VERSION` bump and an ack from A, B and C | A / B / C — recorded by the human owner acting for all roles, 2026-11-28 (D-048) | 4ad7ed9a5813f84dc476794ac15f416763ad43c0b59ea9c15f0c841243dff349 | 98032af928c86a81a6ea619a4aac9ed827eb561e8ad02a6e42b14cc502e65032 |

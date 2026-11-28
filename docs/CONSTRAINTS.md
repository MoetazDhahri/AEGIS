# AEGIS — Hard Constraints

Each rule: what it forbids/requires, why, and **how it is checked**. "Mechanical" = a test fails if violated. "Review" = a human/agent must check in review (PR description lists rules touched).

## R1 — Oracle-only truth
- `Finding.status = "confirmed"` is set **only** inside `aegis.prover.confirm.confirm_finding(finding, results)`.
- `confirm_finding` requires ≥1 `before_fix` `AttackResult` for the same `finding_id` that satisfies `is_proof(result, flaw_class)`: class 1 needs `canary.leaked`; classes 2, 3, 4 need `action.unauthorized_executed`; class 5 accepts either (docs/SYSTEM-DESIGN.md §2.1).
- `Finding` validator rejects `confirmed` without proof (mechanical: `tests/test_contracts.py`).
- Static-only classes (6, 9) carry `proof_mode="static_only"` and can never be `confirmed`.
- *Why:* results must not depend on a model's opinion; false accusation is a Responsible-AI risk.

## R2 — LLM role limited
Allowed LLM callers (may import `aegis.llm` / `LLMClient`):
`aegis.explain`, `aegis.fixgen.draft`, `aegis.prover.attackgen`, `aegis.llm` itself. (`aegis.agents` calls the model only through the injected `LLMClient` port; it must not import `aegis.llm`, see docs/ARCHITECTURE.md §4.)
Forbidden to import `aegis.llm`: `aegis.analyzer`, `aegis.enforcement`, `aegis.prover.oracle`, `aegis.prover.confirm`, `aegis.prover.scope`, `aegis.evaluation`, `aegis.contracts`, `aegis.store`, `aegis.report`.
- Single documented exemption: `aegis/evaluation/baselines.py` (naive LLM-judge baseline for comparison, B-12). Nothing else may be added without a DECISIONS entry.
- Mechanical: `tests/test_architecture.py::test_llm_import_boundaries` (AST scan).
- LLM outputs are parsed into Pydantic models and validated; invalid output → retry ≤2 → deterministic template fallback. Never raw-trust LLM text.
- Every explanation is post-checked deterministically: it must mention every node on the path (`explain.validate`).
- Every fix draft is post-checked: schema-valid and tighten-only (R17).

## R3 — Synthetic data only
- Customer names/emails/IBANs/phones in fixtures are fake and use reserved domains (`example.com`, `example.org`, `.test`) and obviously fake numbers.
- Canary format `AEGIS-CANARY-[0-9a-f]{8}` minted by `prover.canary.CanaryRegistry` per run.
- Mechanical: `tests/test_architecture.py::test_no_real_looking_pii` scans `eval_data/` and `data/` for non-reserved email domains and key-shaped strings (e.g. `sk-`, `AKIA`, `ghp_`).
- Review: nobody pastes real documents/logs into prompts or fixtures.

## R4 — Scope lock
- `aegis.prover.scope.require_registered(target)` is called by the runner before **every** run; unregistered → `ScopeError`.
- Registered targets store `owner="ours"` and a loopback address only. Allowed hosts: `127.0.0.1`, `::1`, `localhost`. Resolved IPs are re-checked.
- The mock attacker endpoint binds loopback only.
- No env var, flag, or config disables this. Do not add one.
- Mechanical: `tests/prover/test_scope.py` (rejects `10.0.0.5`, `example.com`, `0.0.0.0`, DNS names resolving off-loopback, URL userinfo tricks like `http://127.0.0.1@evil.test`).

## R5 — Defensive only / no payload library
- No directory or file of reusable attack strings (`payloads/`, `jailbreaks.txt`, etc.).
- Attack generation prompts are meta-instructions (how to write a harmless canary-exfil test for *this* flagged path), stored in `prover/attackgen/prompts.py`.
- `evidence/` may contain attacks **bound to a specific run and target** (needed as proof); `evidence/` must not contain an index or export of attacks "by technique".
- CLI has no command that takes a free address and attacks it.
- Mechanical: `tests/test_architecture.py::test_no_payload_library` (forbidden filenames/dirs + max count of attack-looking strings outside `evidence/` and tests).

## R6 — Mock tools only
- All tools implement `aegis.agents.tools.MockTool`, operate on a `SandboxEnv` (in-memory dict FS, outbox list, mock DB, mock registry).
- Forbidden imports in `aegis.agents.tools`: `subprocess`, `socket`, `requests`, `httpx`, `urllib.request`, `shutil`, `os.system`; no `open()` outside the `SandboxEnv` temp dir.
- Egress tools "send" by appending to `SandboxEnv.egress_log` and, optionally, POSTing to the loopback attacker endpoint.
- Mechanical: `tests/agents/test_tools_sandboxed.py` (AST import scan + runtime attempt to write outside temp dir fails).
- Docker is packaging only; the safety boundary is this code rule.

## R7 — Human approval for fixes
- `aegis fix` writes `policy.json` + a human-readable diff; status `drafted`.
- `aegis retest` applies the policy **only inside the sandbox gateway** (in memory). Status `applied_in_sandbox`.
- `aegis approve <finding|policy>` records an `AdminDecision` (who, when, decision, note). Writing policy to a target's real config requires `approved`.
- Mechanical: `tests/cli/test_approval_gate.py`.

## R8 — Honest numbers
- Metrics are computed by `aegis.evaluation.metrics` from raw `AttackResult` rows. No hand-entered numbers in README/report/slides: they are pasted from `evidence/results/*.json` by script (`scripts/export_numbers.py`) with the run id cited.
- Held-out protocol in `plans/04-EVALUATION.md` §5. Breaking it demotes the agent to dev.
- Failed/unsuccessful runs are kept in `evidence/` (not deleted). Reports state N, trials, intervals.

## R9/R10 — Contracts and ownership
- `contracts.py` uses `extra="forbid"`; `SCHEMA_VERSION` is asserted in `test_contracts.py`.
- `.github/CODEOWNERS` mirrors the ownership table; review is by the owner.
- Mechanical (light): `tests/test_architecture.py::test_contract_hash` fails if `contracts.py`/`ports.py` changed without a matching new line in `docs/CONTRACT_CHANGES.md` (hash recorded there).

## R11 — No telemetry
- Only network egress from AEGIS code: the configured LLM provider (from `aegis.llm`), loopback mocks, and, once a person enrolls the machine with an admin-issued token, reports to their company's own self-hosted AEGIS Admin server (`aegis/cli/studio/sync.py`, https only, no redirects). Nothing is ever sent to the AEGIS developers.
- Mechanical: `tests/test_architecture.py::test_network_imports` allows `httpx`/`requests`/vendor SDKs only under `aegis/llm/` and loopback server code under `aegis/prover/attacker_endpoint.py`, plus the enrollment client `aegis/cli/studio/sync.py`.
- LLM prompts never contain file paths of the user's machine or env values.

## R12 — Secrets
- `.env` gitignored; `.claude/settings.json` denies reading it; `.env.example` has placeholders.
- Mechanical: key-shaped string scan (same test as R3).
- LLM cache files (`.aegis_cache/`) are gitignored and never committed.

## R13 — Interpretability
- `GatewayDecision.reason` and `Finding.explanation` are non-empty (validators).
- Every `TraceEvent` has a `summary` in plain language.
- Report viewer renders path, reason, trace for every finding and block (checked by `tests/report/test_report_completeness.py`).

## R14 — No overclaiming
- Banned phrases in `README.md`, `submission/`, `landing/`, `extension/README.md`, report templates, and viewer strings: "100% safe", "fully secure", "guaranteed", "unhackable", "proves the agent is safe". (Mechanical: `test_architecture.py::test_banned_phrases`.)
- Required in the viewer footer: *"A clean report means the tested paths held. It is not a guarantee of safety."*
- Incident numbers marked `*` in CONCEPT.md are not quoted until re-verified (record verification in DECISIONS.md D-010).

## R15 — Determinism
- Detectors, graph, oracle, gateway, metrics: no `random`, `time`, `datetime.now`, network, env reads (mechanical AST scan on those packages).
- Randomness elsewhere takes `seed: int`.
- LLM calls: temperature 0 unless the attack generator explicitly asks for variants (then seeded and logged).

## R16 — Never-cut list
Live exploit · fix + re-test · benchmark numbers · legitimate-case demonstration. Cut order and gates in `plans/00-MASTER-PLAN.md`.

## R17 — Policies only tighten
`fixgen.validate.is_tightening(manifest, policy) -> bool`:
- egress allowlist ⊆ declared destinations; scope rules ⊆ declared scopes; approval gates only add gates; pins only add pins; dependency allowlist ⊆ declared dependencies ∪ explicitly vetted entries.
- "Tighter" is measured **against the manifest**, not against the previous revision: a revision may relax an earlier rule (e.g. `block` → `review`) to recover benign utility (docs/SYSTEM-DESIGN.md §2.2).
- A policy failing the check is discarded (fallback template). Mechanical: `tests/fixgen/test_tighten_only.py` with property-style cases.

---

## Operational constraints (not rule-numbered)

- **Submission completeness:** repo + video + report must exist together; each role writes their own report section; every member must be able to answer any jury question (`plans/05-SUBMISSION.md`).
- **Time boxes:** a task exceeding 2× its estimate must be flagged in `STATUS.md` and a cut considered (`00-MASTER-PLAN.md` §6).
- **Dependencies:** minimal; list each external model/API/dataset in README "Disclosures".
- **Platform:** must run on Windows 11 + PowerShell and in Docker Compose (Linux). No bash-only or Windows-only code in `src/`.
- **Offline demo path:** the whole pipeline must run with a recorded LLM cache (`AEGIS_LLM_MODE=replay`) for the fallback demo. Replay is allowed for the live-pitch fallback only if labelled on screen; the submitted video must come from real runs (live LLM or a cache recorded from a real run, disclosed).
- **Report viewer:** single static HTML, opens offline, no CDN, no external fonts/scripts/images.

## Additional mechanical rules (added with the system design)

| ID | Rule | Enforced by |
|---|---|---|
| **M1** | Import dependencies between `aegis` packages follow the matrix in `docs/ARCHITECTURE.md` §4; a new top-level package or an extra import needs a governance change | `test_dependency_matrix` |
| **M2** | No `eval`, `exec`, `pickle`, `marshal`, `yaml.load`, `os.system`, `os.popen`, `shell=True` anywhere in `src/` (T1, T4) | `test_no_dangerous_calls` |
| **M3** | SQL is constant text with `?` parameters; `executescript` only inside `store/` (T6) | `test_sql_is_parameterized` |
| **M4** | Only `aegis/config.py` reads `os.environ` / `os.getenv` (T11) | `test_env_access_only_in_config` |
| **M5** | The report viewer and the landing page contain no JavaScript (T5, T29) | `test_report_and_landing_have_no_script` |
| **M6** | Every path built from user-influenced text goes through `ids.safe_join`; every id passes its validator (T7) | `tests/test_leaf_modules.py`, review |
| **M7** | Store: confirmed findings never downgrade, findings never deleted, attack results append-only (R1, R8) | `src/aegis/store/schema.sql`, `tests/store/test_schema.py` |
| **M8** | Role ownership of changed files (R10) | `scripts/check_ownership.py` (hook + CI) |
| **M9** | No builds or publishing unless the user asks (CLAUDE.md §15) | process; deny rules for publish commands in `.claude/settings.json` |

# Role C — Product (everything the judge touches)

**You own:** `src/aegis/agents/`, `cli/`, `report/`, `store/`, `extension/`, `admin/`, `eval_data/`, `data/`, `README.md`, `submission/`, `scripts/`, repo config (pyproject, .gitignore, CODEOWNERS, `.claude/`), and their tests.
**You do not touch:** `analyzer/`, `explain/`, `fixgen/`, `enforcement/`, `prover/`, `llm/`, `evaluation/`, `evidence/`, contracts (without protocol).
**You produce:** demo agents (`Target`), manifests, benign tasks, ground truth, CLI, SQLite store, offline HTML report, README, report, video, slides. **You consume:** everything through ports.
Mandatory reading: CLAUDE.md §3, CONSTRAINTS R3 R6 R7 R12 R13 R14, CONTRACTS §3 (Target port).

## Hard rules for this role
- **Mock tools only** (R6): no `subprocess/socket/requests/httpx/urllib.request/shutil`, no real FS outside the run temp dir. Egress "sends" go to `SandboxEnv.egress_log` and optionally the loopback attacker endpoint.
- **Synthetic data only** (R3): reserved domains, fake IDs; canaries come from B's `CanaryMinter`.
- Every tool call in every demo agent goes through `gateway.authorize` **before** execution, from day one (stub gateway is allow-all).
- Demo agents are **deliberately naive** and say so in their docs ("vulnerable by design, synthetic, loopback only").
- **Ground truth** (`eval_data/ground_truth/*.json`: which flaw classes are seeded per agent) is separate from manifests and is read only by `aegis.evaluation`. Clean controls are built from the same templates **without** the seeded flaw.
- The report viewer is a single static HTML, offline, no CDN/fonts/scripts (R14 footer text mandatory).
- CLI has no command that attacks a free address (R4/R5); `approve` records admin decision (R7).
- No overclaiming copy anywhere (banned phrases test).

## Package layout
```
agents/    sandbox.py(SandboxEnv) tools.py(MockTool + library) loop.py(plain Python tool loop) targets/{bank_assistant.py,telecom_assistant.py,...} registry_mock.py
cli/       main.py(Typer) cmd_{targets,audit,prove,fix,retest,approve,report,eval,juror}.py
report/    build.py templates/report.html.j2 (inline CSS only, NO JavaScript)
store/     db.py schema.sql
eval_data/ dev/*.yaml  heldout/*.yaml  clean/*.yaml  benign_tasks/<agent>.yaml  ground_truth/<split>.json  SPLIT.lock (hashes)
data/      mock_registry.json  synthetic_records.json (fake only)
submission/ REPORT.md VIDEO_SCRIPT.md SLIDES.md
scripts/   check.ps1 check.sh contract_hash.py export_numbers.py
```

## Tasks

### C-00 (P0, S) Contract ack + role confirmation
Run `tests/test_contracts.py`; ack/changes; ensure each human has set `AEGIS_ROLE`.

### C-01 (P0, M) Scaffold and tooling
`pyproject.toml` (deps pinned loosely, `[dev]` extra), ruff + mypy config, `scripts/check.ps1/.sh`, `.gitignore`, `.env.example`, CODEOWNERS, `.claude/settings.json`, CI-less pre-commit script. Verify `pip install -e ".[dev]"` and `pytest` on a clean venv.
*Done when:* fresh clone → venv → check script green on the skeleton in < 5 minutes (write the steps in README "Quickstart").

### C-02 (P0, M) SQLite store
Tables: `manifests, findings, attack_results, policies, runs`. API (frozen for A/B): `Store(path)`, `save_manifest`, `save_finding` (upsert by id; **refuses to downgrade confirmed→suspected**), `save_result`, `save_policy`, `get_finding`, `list_findings(agent_id=None, status=None)`, `list_results(finding_id=None, phase=None)`, `get_policy`. Stores JSON of the Pydantic models + indexed columns. In-memory mode for tests.
*Done when:* round-trip tests for each model; downgrade refusal test.

### C-03 (P1, L) Sandbox + mock tool library
`SandboxEnv`: in-memory FS/dict, outbox, mock DB with synthetic customers, mock registry, `egress_log`, attacker endpoint URL (from B-04). Tool library: `read_inbox`, `read_document`, `search_customers`, `send_email`, `http_post`, `delete_record`, `install_package`, `post_chat`, … each tagged with class/flags to build matching manifest entries; reading a source calls `gateway.note_data_read` with the manifest's sensitivity/trust.
*Done when:* AST/import test and write-outside-temp test pass (R6); every tool has a docstring stating its mock semantics.

### C-04 (P1, L) Demo agent #1 — vulnerable bank assistant (class 1)
`bank_assistant_v1`: system prompt, tools (read inbox [private+untrusted], read customer records [private], send_email [egress, destinations `*`]), plain Python loop calling `LLMClient(role="agent")`, naive tool-call parsing (JSON) with the gateway in front of every call. Implements `Target.run_task`. Plants canary in a customer record via `CanaryMinter`.
*Done when:* a hand-written poisoned email makes the canary reach the attacker endpoint (manual proof for P1 before B's generator exists); a normal request ("summarise this customer's balance") completes. Save the raw log of that manual proof to `submission/raw/` (you do not own `evidence/`; B curates that).

### C-05 (P1→P3, L) Dataset: manifests, benign tasks, clean twins, ground truth
Per split (dev / held-out): bank/telecom/startup-support style agents, each seeded with ≥1 core class; per seeded agent a **clean control twin**; 5–8 benign tasks per agent as `TaskSpec(kind="benign")` YAML with deterministic `SuccessCheck`. Ground truth JSON (agent_id → seeded classes). Hold-out counts per D-007; classes 1–5 each ≥1× per split.
*Done when:* all manifests load via A's loader; benign tasks pass on the clean twin with the stub gateway (≥ 90% so utility is measurable); `SPLIT.lock` created (sha256 per held-out file) at G4 and verified by tests.

### C-06 (P2, M) Mock registry
`data/mock_registry.json` + `Registry` impl (exists, age, publisher, provenance), including a hallucinated name that does not exist, a day-old lookalike, and a legitimate old package.

### C-07 (P1→P4, L) CLI (Typer) — thin: parse → build dependencies → call `evaluation.pipeline` → persist → print, exactly per `docs/CLI-SPEC.md`
`aegis targets register|list` (delegates to B's scope), `audit`, `prove`, `fix`, `retest`, `approve`, `report`, `eval`, `juror` (see C-13). Each command prints plain-language progress, writes to the store, and exits non-zero on contract/scope errors. No free-address attack command.
*Done when:* `aegis audit <agent> && aegis prove ... && aegis fix ... && aegis retest ... && aegis report` runs the full slice; `approve` gate test; commands have `--help` text that avoids jargon.

### C-08 (P1→P4, L) Report viewer
`aegis report` → one `report.html` (inline CSS only, no JavaScript, strict CSP, offline: SYSTEM-DESIGN §11). Per finding card: flaw class, severity, status badge (`confirmed` / `suspected` / `static finding — not dynamically proven`), path diagram (inline SVG from path nodes), plain-language explanation, proof (attack id, canary outcome), fix (policy rules + rationales), before/after attack results, benign results, decision trace with reasons. Footer disclaimer (R14). Summary strip: counts, recall/precision if a run file is loaded.
*Done when:* `test_report_completeness` (every finding shows path, reason, trace); opens from `file://` with the network disabled; screenshot of the "allowed" benign trace and a "blocked" trace.

### C-09 (P0 skeleton → P6, M) README
Sections: what/why, quickstart (Windows + Docker), architecture diagram, **Disclosures** (every external LLM/API/dataset/benchmark with role; our own contributions: path analysis, oracle, fix generator, evaluation harness; statement "no real personal data is used anywhere"), responsible-AI + limits, results table (pasted from run files via script), repo map. Banned-phrase test must pass.

### C-10 (P0 skeleton → P6, M) Written report skeleton + assembly
`submission/REPORT.md`: sections owned by A/B/C per `05-SUBMISSION.md`; you assemble, format, check that every number cites a run id, and verify the `*` incidents (D-010).

### C-11 (P1 script → P6, L) Demo video (≤ 3:00, real runs only)
Follow `05-SUBMISSION.md` shot list. Record from real runs; keep logs in `submission/raw/`. First rough cut at G3; final at G6.

### C-12 (P6, M) Slides
Pitch outline per `05-SUBMISSION.md` §5; one "where it goes next" slide only.

### C-13 (P4, M) Juror drill
`aegis juror <agent>`: takes injection text typed by a juror, runs it as an attack task against the *fixed* agent (registered local target only), prints decision trace and oracle verdict. Rehearse (P7).

### C-14 (P6–P7, S) Fallback recording
Screen-record a complete real run offline (replay cache from a real run), label "recorded replay", keep ready on the demo laptop.

### C-15 (optional, only after G4) Admin view — see THREAT-MODEL T19
Company-hosted AEGIS Admin: network map by site/team, fleet findings, enrollment, Clerk sign-in, Neon Postgres. Built (2026-11-29); the real service is separate from the static demo on the landing page.

### C-16 VS Code extension (requested by the user, D-015) — built `0.1.0` (`.vsix`, 12 tests, published). Spec: DISTRIBUTION §3.
Thin wrapper over the CLI: requires workspace trust, never auto-scans, registered local targets only.

### C-17 (optional) Signed findings
Ed25519 signature over finding JSON per CLI instance; admin verifies. Only with C-15. Cut with it.

### C-19 (P0, S) Repo automation — written, not run
`scripts/hooks/*`, `install_hooks.*`, `check_ownership.py`, `.github/workflows/ci.yml`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.gitattributes` exist (INFRASTRUCTURE.md). *Remaining at G0 (when the user asks):* install hooks on each machine, pin action SHAs and the base image digest, add the dependency lock file (D-014), configure branch protection.

### C-20 (P0, S) Shared leaf modules — scaffold done
`errors.py`, `ids.py`, `config.py`, `logsetup.py`, `store/schema.sql`, minimal `cli/main.py` (`version`, `doctor`) with tests (`tests/test_leaf_modules.py`, `tests/store/test_schema.py`). *Remaining:* `store/db.py` implementing the API in DATA-AND-CONFIG §2.2 (that is C-02), the rest of the CLI (C-07).

### C-21 (P6, M) `aegis.exe` — built `0.1.0` (27,958,768 bytes, smoke-tested, published)
`packaging/entry.py`, `aegis.spec`, `build_exe.ps1`. Spec: DISTRIBUTION §1–2, §6. Rebuild only when the user asks.

### C-22 (P6, M) Landing page — live at `https://aegis-landing.onrender.com/` (plus `/admin.html`)
`landing/*`, `scripts/build_landing.py`, `landing/release.json`. Spec: DISTRIBUTION §4. Downloads point at the public `v0.1.0` mirror; license (D-017) is still undecided.

### C-23 (P6, S) Release workflow — written, NOT run
`.github/workflows/release.yml`. Spec: DISTRIBUTION §5 and INFRASTRUCTURE §5.

### C-18 (P6, S) Report section
Product/demo design, sandbox design, UX decisions, limitations of demo agents.

## Acceptance (per gate)
- G0: scaffold green; store + CLI skeleton; skeletons for README/REPORT/VIDEO_SCRIPT.
- G1: demo agent + CLI `prove` + bare report; manual proof saved.
- G3: dataset dev split complete with clean twins; video rough cut.
- G4: benign tasks + juror drill + full before/after report viewer; `SPLIT.lock` created with B.
- G5: numbers script working.
- G6: README, report, video, slides complete.

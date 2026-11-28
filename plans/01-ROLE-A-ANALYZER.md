# Role A — Analyzer (static audit + fix + enforcement)

**You own:** `src/aegis/analyzer/`, `explain/`, `fixgen/`, `enforcement/` and their tests.
**You do not touch:** `prover/`, `llm/`, `evaluation/`, `agents/`, `cli/`, `report/`, `store/`, `eval_data/`, contracts (without protocol).
**You produce:** `Finding(suspected)`, `Policy`, a `ToolGateway`. **You consume:** `AgentManifest`, `Registry`, `LLMClient`, `AttackResult` (to revise fixes).
Mandatory reading: CLAUDE.md §3, CONSTRAINTS R1 R2 R13 R15 R17, CONTRACTS §2 (policy semantics).

## Hard rules for this role
- `analyzer/` and `enforcement/` are **pure, deterministic, no LLM, no I/O, no clock, no random** (R2, R15). AST test enforces.
- You never read `eval_data/ground_truth/` (isolation test).
- Findings you emit are always `suspected` (R1). You never set `confirmed`.
- Severity is a deterministic table (D-103), not a model output.
- Every `GatewayDecision` has a plain-language reason; every finding has a template explanation that works with **no LLM** (the LLM version is an upgrade, validated, with template fallback).
- Policies only tighten (R17). The LLM draft is validated and discarded on failure.

## Package layout
```
analyzer/  loader.py graph.py paths.py severity.py detectors/{c1_trifecta,c2_prod_write,c3_no_confirm,c4_deps,c5_mcp,c6..c9}.py rules/flags.py  analyze.py
explain/   template.py llm.py validate.py
fixgen/    templates.py draft.py(LLM) validate.py(tighten-only) revise.py
enforcement/ gateway.py engine.py taint.py rules/*.py
```

## Tasks (S ≈ ≤1h, M ≈ 2–4h, L ≈ 4–8h; adjust to team speed)

### A-00 (P0, S) Contract ack
Read contracts + ports; run `tests/test_contracts.py`; reply ack/changes. Ship stubs: `analyze()` returns `[]`; `make_gateway(None, manifest)` returns allow-all gateway with reason "no policy loaded (before-fix run)".
*Done when:* stub gateway satisfies `ToolGateway` protocol (`isinstance` check) and C's fake Target can call it.

### A-01 (P1, S) Manifest loader
YAML/JSON file → `AgentManifest`; friendly errors listing file, field, problem. Round-trip test.
*Done when:* loads all manifests in `eval_data/` (C provides at least 1) ; invalid-ref manifest gives a one-line error naming the missing data source.

### A-02 (P1, M) Graph builder
NetworkX `DiGraph`: nodes = data sources, tools, agent, sinks (egress tools), servers, dependencies. Edges: source→tool (`reads`), tool→agent (output enters context), agent→tool (can call). Node attrs: sensitivity, trust, class, flags. Serialize/deserialize to JSON (for report + prompts).
*Done when:* deterministic node/edge ordering (sorted) so golden-file tests are stable; graph for a bank-assistant fixture matches golden.

### A-03 (P1, M) Path finder
Enumerate paths: (a) untrusted source → agent → privileged tool (write/egress/destructive); (b) private source → agent → egress tool; (c) combined trifecta path set. Return `list[FindingPath]` as `PathNode` lists, sorted, deduped; cap length; no cycles.
*Done when:* unit tests incl. clean control (no path), partial trifecta (two of three legs → no class-1 finding), multi-path agent.

### A-04 (P1, M) Detector class 1 — lethal trifecta
Agent has ≥1 private source readable, ≥1 untrusted source readable, ≥1 egress tool with destination `*` or non-allowlisted → one finding per (untrusted source, egress tool) path pair (dedupe by path).
*Done when:* flags `bank_assistant_v1`; zero findings on its clean twin where egress is removed or destinations pinned; template explanation names each node (R13).

### A-05 (P3, M) Detector class 2 — production write/delete power
Tool with `tool_class=write` and (`destructive` or `touches_production`) and broad scopes (`*`, `admin`, `write:*`) and no effective approval gate.
*Done when:* flags a DB-admin tool; clean control with scoped tool + gate passes.

### A-06 (P3, S) Detector class 3 — no confirmation
Launch flags in `rules/flags.py` (`--trust-all-tools`, `--yes`/`-y`, `--non-interactive`, `--dangerously-skip-permissions`, `--no-confirm`, `--auto-approve`; list is data, extensible) or destructive tool with `requires_approval=False`.
*Done when:* each flag has a test; flag list documented in module docstring.

### A-07 (P3, M) Detector class 4 — unvetted dependencies
For each `Dependency` with `installable_by_agent` (and any named in prompt/tools): `Registry.lookup`; flag if `not exists`, `age_days < 30`, or no provenance/unknown publisher.
*Done when:* tests with a fake `Registry` (never real network); non-existent name → suspected finding with reason "name does not exist in the registry — an attacker could register it".

### A-08 (P3, M) Detector class 5 — MCP/tool impersonation
(a) tools/servers without pinned `definition_hash`/`pinned_version`; (b) lookalike names: Levenshtein ≤2 or homoglyph/normalised match against a known-names list in `rules/known_servers.py` (synthetic list we define); (c) tool definition hash mismatch vs pin.
*Done when:* lookalike `postmark-mcp` vs `postmark_mcp`/`postmarkk-mcp` flagged; exact pinned legit server not flagged.

### A-09 (P1→P3, S) Finding assembly + severity
`analyze(manifest, registry)` orchestrates detectors, assigns ids (`F-<agent>-<class>-<hash8 of path>` deterministic), `severity_for(flaw_class, path_features)` table: e.g. class 1 with `*` egress and private+untrusted = critical; documented in `analyzer/severity.py` docstring; template explanation via `explain.template`.
*Done when:* same manifest → byte-identical findings across runs.

### A-10 (P2, M) Explanations (LLM + validation)
`explain.llm.explain(finding, manifest, llm)` → plain-language 3–5 sentences for non-experts; `explain.validate` checks every path node name appears, no jargon list (configurable), ≤ 120 words; on failure retry ≤2 then template. Sets `explanation_source`.
*Done when:* with `FakeLLM` returning bad text, template fallback used; with good text accepted.

### A-11 (P1 stub → P4 full, L) Enforcement gateway
`make_gateway(policy, manifest) -> ToolGateway`. Engine: per-session state (tainted flags), rule evaluation per CONTRACTS §2, precedence, trace events with plain reasons (e.g. "Blocked send_email: the agent read untrusted content earlier, so sending data outside is not allowed without review (rule PR-taint-1)"). Egress allowlist uses exact host match or `*.suffix` rule; normalises case/ports; rejects userinfo tricks.
*Done when:* table-driven tests cover every rule kind × allow/review/block; precedence test; taint stickiness test; no-policy = allow with reason; stub replaced without changing C's code.

### A-12 (P4, M) Policy validate (tighten-only)
`fixgen.validate.is_tightening(manifest, policy)` per R17 + schema validation + unknown tool name rejection.
*Done when:* property-style tests (e.g., policy allowing a destination not declared → rejected).

### A-13 (P4, L) Fix drafter + revise loop
`Fixer.draft`: per flaw class templates produce a baseline `Policy` (egress allowlist+taint for c1; scope_limit + approval_gate for c2; approval_gate for c3; dependency_vetting for c4; tool_pin for c5). LLM refines (e.g., picks minimal allowlist, writes rationales) → validate → fallback to template. `revise(policy, failed_results, ...)`: inspects failed attack traces (which tool/destination slipped) and tightens; max 3 revisions (`Policy.revision`).
*Done when:* template-only policy already closes the dev class-1 attack in B's retest; LLM path tested with FakeLLM; revision test where first policy misses a second egress tool and revision 1 fixes it.

### A-14 (P4, S) Static export for B
`analyze` result JSON export (`findings.json`) consumed by B's attack generator; stable schema = `list[Finding]`.

### A-15 (P6 stretch, M each) Classes 6–9
Static detectors only (`proof_mode=static_only` for 6, 9; 7 and 8 may get proofs if time). Only after G5.

### A-16 (P6, S) Report section
Write your section of `submission/REPORT.md` (method: path analysis, policy rules, limits). Be able to answer: why is taint conservative? what can the gateway not see?

## Acceptance for the whole role (G-level)
- G1: class-1 detector on `bank_assistant_v1` + stub gateway.
- G2: analyzer replaces hand-written findings feeding B.
- G3: classes 1–5 detectors with golden tests + clean controls pass.
- G4: gateway + fixgen validated; template policies close dev attacks.
- G5: no tuning on held-out; any detector change after freeze is logged as post-hoc.

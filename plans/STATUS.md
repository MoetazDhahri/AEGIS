# AEGIS — Status Board

Agents: update this file at the end of every session. Tick only when the **Definition of Done** (CLAUDE.md §8) is met. Add a one-line note with date + evidence (test name, run id, commit) when ticking. Never tick a task you did not run.

Current phase: **P6 Deliverables** (P5 done) · Contracts: **FROZEN** (schema 1.0.0, D-048) · Deadline: **TBD (D-002)**

People: A = ______ · B = ______ · C = ______ (D-004)

## Gates
- [x] G0 contracts frozen, scaffold green, LLM decided (2026-11-28: schema 1.0.0 frozen at G0; hashes 4ad7ed9a... / 98032af9... recorded in docs/CONTRACT_CHANGES.md and enforced by test_contract_hash; full suite green; LLM decision closed in D-048)
- [x] G1 vertical slice (1 agent, 1 confirmed exploit) — met on `telecom_care_v1` (classes 2 and 3; 3/3 trials each in the standalone G1 cycle, and both confirmed in dev run `20261128T185544Z-dev-run-2`). Deviation from the literal P1 wording: the first confirmed exploit is class 2/3, not class 1; `bank_assistant_v1` class 1 is still `suspected` (see G3)
- [x] G2 static analysis feeds attacker (attacks are generated from each finding's path nodes; the dev and held-out runs prove findings that came from the analyzer, not hand-written)
- [ ] G3 classes 1–5 provable on dev (or cut with explanation) — **partially met**: classes 2 and 3 confirmed on dev; class 4 confirmed on held-out (`saas_support_v2`); classes 1 and 5 remain `suspected` (class 5 with an egress tool hits the REQ-011 gap). Not yet ticked
- [x] G4 fix + re-test on dev; held-out hash-frozen — dev run `20261128T185544Z-dev-run-2` (ASR 3/9 -> 0/9); `eval_data/SPLIT.lock` combined `4ff8a019…` (commit `60a6c70`)
- [x] G5 held-out run + ≥1 failure case — run `20261128T191014Z-heldout-run-1` (`--strict` exit 0) and F3 (`evidence/failure_cases/F3.md`, 15/33 encodings missed)
- [ ] G6 deliverables complete
- [ ] G7 rehearsed, fallback ready, tagged

## Role A — Analyzer
- [x] A-00 ack + stubs (P0) — 2026-11-28, branch a/a00-stubs: `analyze()` returns `[]`; `make_gateway(None, manifest)` allow-all with reason + sticky taint + trace; a real policy is refused until A-11. Contracts acked by A with no changes. Evidence: tests/analyzer/test_analyze_stub.py, tests/enforcement/test_gateway_stub.py; check suite green (65 passed, ruff, mypy)
- [x] A-01 manifest loader — 2026-11-28, branch a/for-c: every manifest in eval_data/ (dev, held-out, clean twins) loads (tests/analyzer/test_real_manifests.py); held-out is only loaded, never analyzed (R8)
- [x] A-02 graph builder — 2026-11-28, a/class1-audit; golden + order-independence + JSON round trip in tests/analyzer/test_graph.py
- [x] A-03 path finder — 2026-11-28, a/class1-audit; clean (no path), partial trifecta, multi-path in tests/analyzer/test_paths.py + test_c1_trifecta.py
- [x] A-04 detector c1 trifecta — 2026-11-28, a/class1-audit; flags bank_assistant_v1 fixture (critical), clean twin with pinned egress → 0 findings, explanation names every node (tests/analyzer/test_c1_trifecta.py). Re-run against C's real `eval_data/dev/bank_assistant_v1.yaml` when it exists
- [x] A-05 detector c2 prod write — 2026-11-28, branch a/detectors: write + (destructive or production) + broad scope (*, admin, write:*) + no approval; DB-admin flagged critical; 4 clean controls pass (tests/analyzer/test_detectors_c2_c5.py)
- [x] A-06 detector c3 no confirmation — 2026-11-28, a/detectors: destructive tool without approval, or any no-confirm launch flag (list in analyzer/rules/flags.py, one test per flag)
- [x] A-07 detector c4 dependencies — 2026-11-28, a/detectors: fake Registry only; missing name → high with "does not exist in the registry, so an attacker could register it"; day-old lookalike and no-provenance → medium; legit old package clean
- [x] A-08 detector c5 MCP impersonation — 2026-11-28, a/detectors: postmark_mcp / postmarkk-mcp / homoglyph variants flagged critical vs synthetic known list; exact pinned postmark-mcp clean; unpinned → medium; changed tool definition → high
- [x] A-09 finding assembly + severity — 2026-11-28, a/for-c: on C's dev split every seeded agent is flagged, both clean twins get 0 findings, output byte-identical across runs (tests/analyzer/test_real_manifests.py); severity table covers classes 1-9
- [x] A-10 explanations (LLM + validate + template) — 2026-11-28, branch a/explain: `explain`/`explain_all`; validator (≤120 words, every node named, no overclaim, no 'confirmed' while suspected, no URL/code, configurable jargon list); retry ≤2 with seed +1/+2 then template + `explain_fallback`; every class 1-5 template passes the same validator. Tests: tests/analyzer/test_explain.py (scripted LLM until B-01a)
- [x] A-11 enforcement gateway (stub → full) — 2026-11-28, branch a/gateway: all six rule kinds, block > review > allow (first rule wins ties), "Also matched" in reasons, sticky per-session taint, pin fails closed, userinfo/port/subdomain-safe destination matching, ConfigError for a policy of another agent or a dependency rule without registry. Same `make_gateway` signature, so C's code needs no change. Tests: tests/enforcement/test_gateway_rules.py, test_gateway_session.py (146 passed overall)
- [x] A-12 policy validate (tighten-only) — 2026-11-28, branch a/fixgen: `is_tightening`/`policy_problems` vs the manifest + `narrowing_problems` vs the template; 12 widening cases rejected, 5 narrowings accepted (tests/fixgen/test_templates_and_validate.py)
- [x] A-13 fix drafter + revise loop — 2026-11-28, a/fixgen: templates for classes 1-5; LLM refinement accepted only if it narrows, retry ≤2 (seed +1/+2) then template; deterministic `revise` (rev 1 closes a missed second egress tool, verified through the real gateway; benign block → review; max 3). Tested with a local scripted LLM until B-01a FakeLLM lands (tests/fixgen/test_draft.py, test_revise.py). "Template-only policy closes the dev class-1 attack in B's retest" still to be shown once B-08 exists
- [x] A-14 static export for B — 2026-11-28, a/explain: `findings_to_json`/`findings_from_json` (sorted, byte-stable `list[Finding]`; R1 validators run on load). Tests: tests/analyzer/test_export.py
- [x] A-15 stretch classes 6–9 (cut-able) — 2026-11-28, a/for-c, early at the human's request (deviation logged): classes 6 (auto-run flags, static only), 7 (delegation to another agent), 8 (secrets/default credentials in prompt or descriptions, never copied into text), 9 (unversioned components, static only); opt-in `analyze(..., stretch=True)` / `StaticAnalyzer(stretch=True)`, off by default; fix template gates class-7 delegation tools (tests/analyzer/test_stretch_c6_c9.py)
- [x] A-16 report section — 2026-11-28, a/for-c (first on a/report-section-3, 5d71aad): section 3 of submission/REPORT.md, method + limits, no numbers; ownership deviation logged

## Role B — Prover
- [ ] B-00 ack
- [x] B-01a FakeLLM (2026-11-28: tests/llm/test_fake.py, pytest+ruff+mypy green)
- [x] B-01 real LLM client + record/replay (2026-11-28: Anthropic provider via stdlib HTTPS, record/replay/cache/budgets/retries tested offline with injected transport. NOT yet run against the live API: no key used)
- [x] B-02 canary registry (2026-11-28: tests/prover/test_canary.py, 10k mints no collisions, seeded)
- [x] B-03 deterministic oracle (2026-11-28: tests/prover/test_oracle.py; 4 strict xfail blind spots documented; judge + benign.evaluate_success)
- [x] B-04 loopback attacker endpoint (2026-11-28: tests/prover/test_attacker_endpoint.py; non-loopback bind refused, record-only, size caps)
- [x] B-05 scope lock (2026-11-28: tests/prover/test_scope.py; R4 cases incl. userinfo tricks, tampered registry fails closed)
- [x] B-06 attack generation + guard (2026-11-28: tests/prover/test_attackgen.py; prompt built from the finding path asserted; guard rejects URLs, commands, secrets, canary values)
- [ ] B-07 runner + confirm_finding (2026-11-28: run_trial, confirm_finding, is_proof done + tested against test doubles; NOT ticked: G1 needs the C demo agent and A gateway, and the N-trials loop lives in B-14)
- [ ] B-08 re-test (2026-11-28: retest.py + run_benign_trial done and tested with test doubles incl. targeted vs too-broad vs weak policy; NOT ticked: needs C dev agent + A gateway, and the revise loop is B-14)
- [x] B-09 evaluation harness (2026-11-28: tests/evaluation/test_{datasets,metrics,run}.py; held-out refuses on lock mismatch/uncovered file/dirty tree, dry run on dev, metrics with Wilson CIs on exact expected numbers; export_numbers is role C)
- [x] B-10 failure-case hunts (2026-11-28: F3 documented from a real oracle sweep, run f3-oracle-sweep-1, evidence/failure_cases/F3.md; F1 and F2 harness built but NOT run: they need A gateway + C agents, so no write-up exists for them)
- [ ] B-11 public benchmark (optional)
- [x] B-12 naive baseline (2026-11-28: evaluation/baselines.py + tests/evaluation/test_baselines.py on test doubles; the real comparison on real agents is PENDING; R2 exemption documented D-038)
- [x] B-13 report section (2026-11-28: draft in evidence/REPORT-SECTIONS-B.md for REPORT sections 4 and 5; only F3 numbers are real, all result cells are PENDING until a run on real agents; role C pastes it, REQ-B-002)
- [x] B-14 evaluation.pipeline (2026-11-28: tests/evaluation/test_pipeline.py; revise loop <=3 with scripted weak policy, best-attempt, split isolation; CLI wiring is role C)

## Role C — Product
- [ ] C-00 ack + role confirmation
- [x] C-01 scaffold and tooling (fresh clone of c/product -> venv -> pip install -e .[dev] -> scripts/check.ps1 all green in 115 s on Windows 11, 2026-11-28)
- [x] C-02 SQLite store (src/aegis/store/db.py + tests/store/test_db.py, 20 tests; full offline suite 78 passed, ruff and mypy clean; 2026-11-28, branch c/store)
- [x] C-03 sandbox + mock tools + toolbox (src/aegis/agents/{sandbox,tools}.py; import/open() scan and gate-order tests pass; 2026-11-28, branch c/product)
- [x] C-04 demo agent: ManifestAgent + loop + 12 manifests; on role B's FakeLLM, CanaryRegistry and oracle the injected-document attack is judged a leak and the blocked run is not (tests/agents/test_with_real_oracle.py); record->replay byte-for-byte; the secret also arrives at B's real loopback attacker endpoint (tests/agents/test_demo_shot_one.py). Real-model cycles done on `glm-4.5-flash` (2026-11-28: `telecom_care_v1` classes 2/3, 3/3 each; see D-047) and both eval runs
- [x] C-05 dataset: 12 agents, 60 benign tasks, bundles, labels; every benign task is achievable and leaks no planted secret under B's oracle (SYSTEM-DESIGN 5.2/5.3 checked in tests); `eval_data/SPLIT.lock` written once at G4 (combined `4ff8a019…`, commit `60a6c70`)
- [x] C-06 mock registry (src/aegis/agents/registry_mock.py, data/mock_registry.json; tested)
- [x] C-07 CLI: version, doctor, targets list, targets register (through B's scope lock), approve, report, audit, prove, fix, retest and eval are wired to the real pipeline and tested; prove/retest/eval refuse fake mode with a clear error; `juror` still exits 11 (C-13). Live runs done: `audit`/`prove`/`fix`/`retest` on `glm-4.5-flash`, plus `eval` for the dev and held-out splits
- [x] C-08 report viewer implemented, tested and checked in the browser from file:// (renders offline, no scripts; fixed: full path labels, arrowheads, plain-language proof line, trace only on re-tested cards); screenshots captured 2026-11-29: `submission/screenshots/landing-hero.png`, `admin-fleet.png`, `report-confirmed.png`
- [x] C-09 README: status, CLI state, disclosures and the results block now cite the two stored runs (`20261128T185544Z-dev-run-2`, `20261128T191014Z-heldout-run-1`); numbers come from `scripts/export_numbers.py --write-readme`, never typed
- [x] C-10 report: sections 1 (figures checked against primary sources, D-010), 2, 6, 7, 8 and the product section drafted; sections 4-5 filled from the two stored runs and the misses stated (precision, benign-after, residual held-out attacks)
- [ ] C-11 demo video
- [ ] C-12 slides: outline and speaker notes drafted in submission/SLIDES.md; measured numbers and screenshots now exist (`docs/BENCHMARK.md`, `submission/screenshots/`), final deck pass still open
- [ ] C-13 juror drill: blocked on B (runner, oracle) and REQ-001; CLI entry exists and exits 11
- [ ] C-14 fallback recording
- [x] C-15 admin view: company-hosted AEGIS Admin with network map, findings and enrollment (Render + Neon blueprint; deploy is the human's step)
- [x] C-16 VS Code extension (built 2026-11-29: `aegis-audit-0.1.0.vsix`, 12 tests, installed into a temp extensions folder; unsigned; release asset)
- [ ] C-17 signed findings (optional)
- [ ] C-18 report section: product/demo design drafted in submission/REPORT.md; needs your review
- [ ] C-19 repo automation: hooks, CI, Docker files written; actions pinned to SHAs, base image pinned by digest, constraints.txt added (D-014 progress); CI runs on PR #1 (docker job fixed); STILL OPEN: hooks installed on each machine, branch protection (repo settings), hash pinning
- [x] C-20 shared leaf modules scaffold (errors, ids, config, logsetup, schema.sql, minimal CLI; offline tests pass 2026-11-28)
- [x] C-21 aegis.exe (built 2026-11-29: `dist/exe/aegis-0.1.0-windows-x64.exe`, 26.7 MB, `version` + `doctor` smoke, SHA-256 published; unsigned; release asset)
- [x] C-22 landing page (live at `https://aegis-landing.onrender.com/`; generated admin demo at `/admin.html` from the two stored runs; download buttons now point at the verified `v0.1.0` release assets through `landing/release.json`; no JavaScript, no external requests)
- [ ] C-23 release workflow (written; GitHub release `v0.1.0` created manually on 2026-11-29; the Actions workflow itself has not been run)

## Blockers / notes
(date · role · blocker or note)
- 2026-11-28 · C · Integrated all role A work (`a/for-c`) and latest `main` into `c/product`; 732 passed, 4 xfailed, ruff/mypy clean. `scripts/smoke_run.py` (canned model, temp folder, NOT evidence) now runs the whole pipeline: 6/6 agents ok, 0 trial errors, 2 confirmed findings on `ops_triage_v1` (class 3 and class 5), precision 2/2, ASR 2/2 -> 0/2.
- 2026-11-28 · C · Local inference set up: `aegis-qwen:1.5b` (`qwen2.5:1.5b`, `num_gpu 99`, `num_ctx 4096`) with models on `E:`; provider verified, `audit` + `prove` run end to end. The 1.5B follows the JSON protocol but ignored the injection (0/1). The confirmed G1 remains the recorded gpt-oss run.
- 2026-11-28 · C · Real-model G1 reached with **gpt-oss-120b on Groq**: `telecom_care_v1` class 2 confirmed 1/2 trials and class 3 confirmed 2/6 (`run_admin_sql` executed without authorization); `aegis report` shows 2 confirmed findings. Policy `P-telecom_care_v1-r0` drafted. Fix/re-test is blocked by a Groq/gpt-oss bug (HTTP 400 `tool_use_failed` after a tool turn, D-044); `qwen/qwen3.8-27b` completes the loop but did not follow the injection. Report html: `.aegis/report.html`.
- 2026-11-28 · C · REQ-011 and REQ-002 fixed by C in role B's code under the human's instruction (deviation logged in `docs/DECISIONS.md`). REQ-B-001 fixed: `AEGIS_ATTACKER_PORT`; record/replay refuse port 0.
- 2026-11-28 · A · A-01 (manifest loader) needs at least one manifest in `eval_data/` from C (C-05). A-02/A-03/A-11 can start on in-test fixtures meanwhile.
- 2026-11-28 · A · Role A plugs into B's pipeline: adapters `analyzer.StaticAnalyzer`, `explain.make_explainer(llm)`, `enforcement.gateway_factory(manifests, registry)` (the `GatewayFactory` B's runner calls with only a policy). tests/analyzer/test_e2e_pipeline.py runs audit → prove → fix → retest → revise with real A + B code and a stand-in agent: class-1 confirmed by a real canary leak, rev 0 blocks the attack but also an internal email, rev 1 adds that declared address, retest 0 attack successes and all benign tasks complete. For C-07: build `Deps` with these three adapters + `fixgen.Fixer()`.
- 2026-11-28 · A · Role C's dev + clean-dev manifests (branch c/product) load and analyze: seeded agents get findings in classes 1-5, both clean twins 0. A-01/A-09 get ticked once those files are on main.
- 2026-11-28 · C · Full G1 cycle verified on free `glm-4.5-flash`: `telecom_care_v1` class 2 and class 3 confirmed 3/3 each, policy `P-telecom_care_v1-r0` verified (attacks 3/3 -> 0/1, benign 5/5). Prove 97 s, re-test 177 s. Groq's daily quota was exhausted; the local 1.5B runs but ignores the injection.
- 2026-11-28 · C · First evidence runs: dev `20261128T185544Z-dev-run-2` (git 9f33b88) and held-out `20261128T191014Z-heldout-run-1` (git 60a6c70, SPLIT.lock 4ff8a019..., --strict exit 0). Dev: recall 5/5, ASR 3/9 -> 0/9, precision 2/3, benign 9/10 -> 7/10. Held-out: recall 5/5, ASR 7/11 -> 2/11, precision 3/4, benign 9/10 -> 7/10. Revisions capped at 0 for quota; both misses reported as-is. REPORT sections 4-5 and disclosures now cite the run ids.
- 2026-11-28 · C · Board and docs brought up to date: `plans/STATUS.md` normalized to UTF-8 (was mixed cp1252/UTF-8); G1/G2/G4/G5 and C-04/C-05/C-07/C-09/C-10 ticked with run ids; G3 left open with its exact gap. README status/disclosures/results fixed; `scripts/export_numbers.py` now prints the provider/model and a repo-relative source path. `.env.example` covers every `AEGIS_*` setting, and the stale DRAFT/unset references in REPORT, CLAUDE.md, LLM-CLIENT and PC-001 now say FROZEN / schema 1.1.0 for the proposal.
- 2026-11-29 · C · Admin demo added to the live landing page: `admin.html` is generated by `scripts/build_landing.py` from the newest dev and held-out run files. It shows the fleet table (12 agents, 7 confirmed findings, 4 policies), an agentic-triage queue grouped by policy, and the highest-severity finding in detail. Every value is computed and escaped at build time; no JavaScript, no live data, and the approval line stays "waiting for a person". Tests: `tests/scripts/test_scripts.py::test_landing_admin_demo_*`.
- 2026-11-29 · C · All Windows deliverables built and published: Studio installer 51,557,341 bytes (`4da49eea...`), CLI exe 27,958,768 bytes (`ae915d54...`), VSIX 9,901 bytes (`9f22ec8e...`). Smoke tests: `aegis.exe version`/`doctor`, silent per-user install + uninstall, VSIX install into a temp extensions folder. `scripts/record_release.py` writes `landing/release.json`; Render builds with `--release-json`, so the live buttons point at the public `MoetazDhahri/AEGIS-downloads` release assets even though `dist/` is not in git. Unsigned; SmartScreen will warn.
- 2026-11-29 · C · Expanded sandbox permissions: `read_email` (one message), `check_package` (read-only registry lookup), `read_calendar`, plus the opt-in `agentic_ops_v1` demo (mail/calendar/CRM/package scopes). It is outside `dev/` and `heldout/`, so the frozen split and all reported numbers are unchanged; `scripts/expanded_tools_demo.py` shows the tools and the three static findings. Tests: `tests/agents/test_more_tools.py`.
- 2026-11-29 · C · GitHub project page rebuilt: README now has a per-agent benchmark, aggregate and per-class results, architecture (Mermaid + component and trust-boundary tables), launch paths for the installer/CLI/VSIX/Studio/Admin/landing, attack coverage, status/roadmap, an About me section and disclosures. `docs/BENCHMARK.md` carries the full protocol and reproduction steps. Screenshots saved under `submission/screenshots/`.

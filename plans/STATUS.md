# AEGIS — Status Board

Agents: update this file at the end of every session. Tick only when the **Definition of Done** (CLAUDE.md §8) is met. Add a one-line note with date + evidence (test name, run id, commit) when ticking. Never tick a task you did not run.

Current phase: **P0 Foundations** · Contracts: **DRAFT** · Deadline: **TBD (D-002)**

People: A = ______ · B = ______ · C = ______ (D-004)

## Gates
- [ ] G0 contracts frozen, scaffold green, LLM decided
- [ ] G1 vertical slice (1 agent, 1 confirmed exploit)
- [ ] G2 static analysis feeds attacker
- [ ] G3 classes 1–5 provable on dev (or cut with explanation)
- [ ] G4 fix + re-test on dev; held-out hash-frozen
- [ ] G5 held-out run + ≥1 failure case
- [ ] G6 deliverables complete
- [ ] G7 rehearsed, fallback ready, tagged

## Role A — Analyzer
- [ ] A-00 ack + stubs (P0)
- [ ] A-01 manifest loader
- [ ] A-02 graph builder
- [ ] A-03 path finder
- [ ] A-04 detector c1 trifecta
- [ ] A-05 detector c2 prod write
- [ ] A-06 detector c3 no confirmation
- [ ] A-07 detector c4 dependencies
- [ ] A-08 detector c5 MCP impersonation
- [ ] A-09 finding assembly + severity
- [ ] A-10 explanations (LLM + validate + template)
- [ ] A-11 enforcement gateway (stub → full)
- [ ] A-12 policy validate (tighten-only)
- [ ] A-13 fix drafter + revise loop
- [ ] A-14 static export for B
- [ ] A-15 stretch classes 6–9 (cut-able)
- [ ] A-16 report section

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
- [ ] B-10 failure-case hunts (≥1 documented)
- [ ] B-11 public benchmark (optional)
- [ ] B-12 naive baseline (recommended)
- [ ] B-13 report section
- [x] B-14 evaluation.pipeline (2026-11-28: tests/evaluation/test_pipeline.py; revise loop <=3 with scripted weak policy, best-attempt, split isolation; CLI wiring is role C)

## Role C — Product
- [ ] C-00 ack + role confirmation
- [x] C-01 scaffold and tooling (fresh clone of c/product -> venv -> pip install -e .[dev] -> scripts/check.ps1 all green in 115 s on Windows 11, 2026-11-28)
- [x] C-02 SQLite store (src/aegis/store/db.py + tests/store/test_db.py, 20 tests; full offline suite 78 passed, ruff and mypy clean; 2026-11-28, branch c/store)
- [x] C-03 sandbox + mock tools + toolbox (src/aegis/agents/{sandbox,tools}.py; import/open() scan and gate-order tests pass; 2026-11-28, branch c/product)
- [ ] C-04 demo agent: ManifestAgent + loop + 12 manifests; on role B's FakeLLM, CanaryRegistry and oracle the injected-document attack is judged a leak and the blocked run is not (tests/agents/test_with_real_oracle.py); record->replay byte-for-byte; the secret also arrives at B's real loopback attacker endpoint (tests/agents/test_demo_shot_one.py); STILL OPEN: one run with a real Claude model (needs an API key in .env)
- [ ] C-05 dataset: 12 agents, 60 benign tasks, bundles, labels; every benign task is achievable and leaks no planted secret under B's oracle (SYSTEM-DESIGN 5.2/5.3 checked in tests); STILL OPEN: SPLIT.lock at G4 (scripts/make_split_lock.py --write, once)
- [x] C-06 mock registry (src/aegis/agents/registry_mock.py, data/mock_registry.json; tested)
- [ ] C-07 CLI: version, doctor, targets list, targets register (through B's scope lock), approve, report done and tested; audit/prove/fix/retest/eval/juror exit 11 until REQ-001 (B's pipeline signatures) and role A land
- [ ] C-08 report viewer implemented, tested and checked in the browser from file:// (renders offline, no scripts; fixed: full path labels, arrowheads, plain-language proof line, trace only on re-tested cards); STILL OPEN: the two screenshots for the video, taken from a real run
- [ ] C-09 README: status, CLI state, results block markers and export script done; disclosures wait for D-001 and real runs
- [ ] C-10 report: sections 1 (every figure checked against primary sources, D-010), 2, 6, 7, 8 and the product section drafted; STILL OPEN: numbers from real runs
- [ ] C-11 demo video
- [ ] C-12 slides: outline and speaker notes drafted in submission/SLIDES.md; numbers and screenshots still missing
- [ ] C-13 juror drill: blocked on B (runner, oracle) and REQ-001; CLI entry exists and exits 11
- [ ] C-14 fallback recording
- [ ] C-15 admin view (optional, cut first)
- [ ] C-16 VS Code extension (user-requested; source written, NOT built; needs CLI C-07)
- [ ] C-17 signed findings (optional)
- [ ] C-18 report section: product/demo design drafted in submission/REPORT.md; needs your review
- [ ] C-19 repo automation: hooks, CI, Docker files written; actions pinned to SHAs, base image pinned by digest, constraints.txt added (D-014 progress); CI runs on PR #1 (docker job fixed); STILL OPEN: hooks installed on each machine, branch protection (repo settings), hash pinning
- [x] C-20 shared leaf modules scaffold (errors, ids, config, logsetup, schema.sql, minimal CLI; offline tests pass 2026-11-28)
- [ ] C-21 aegis.exe (build files written; NOT built — D-015)
- [ ] C-22 landing page (template + generator written; NOT built — D-015)
- [ ] C-23 release workflow (written; NOT run — D-015)

## Blockers / notes
(date · role · blocker or note)

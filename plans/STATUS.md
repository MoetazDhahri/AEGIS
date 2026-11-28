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
- [x] B-10 failure-case hunts (2026-11-28: F3 documented from a real oracle sweep, run f3-oracle-sweep-1, evidence/failure_cases/F3.md; F1 and F2 harness built but NOT run: they need A gateway + C agents, so no write-up exists for them)
- [ ] B-11 public benchmark (optional)
- [x] B-12 naive baseline (2026-11-28: evaluation/baselines.py + tests/evaluation/test_baselines.py on test doubles; the real comparison on real agents is PENDING; R2 exemption documented D-038)
- [x] B-13 report section (2026-11-28: draft in evidence/REPORT-SECTIONS-B.md for REPORT sections 4 and 5; only F3 numbers are real, all result cells are PENDING until a run on real agents; role C pastes it, REQ-B-002)
- [x] B-14 evaluation.pipeline (2026-11-28: tests/evaluation/test_pipeline.py; revise loop <=3 with scripted weak policy, best-attempt, split isolation; CLI wiring is role C)

## Role C — Product
- [ ] C-00 ack + role confirmation
- [ ] C-01 scaffold and tooling
- [ ] C-02 SQLite store
- [ ] C-03 sandbox + mock tools
- [ ] C-04 demo agent #1 (bank, class 1)
- [ ] C-05 dataset: manifests, benign tasks, clean twins, ground truth
- [ ] C-06 mock registry
- [ ] C-07 CLI
- [ ] C-08 report viewer
- [ ] C-09 README
- [ ] C-10 report skeleton + assembly
- [ ] C-11 demo video
- [ ] C-12 slides
- [ ] C-13 juror drill
- [ ] C-14 fallback recording
- [ ] C-15 admin view (optional, cut first)
- [ ] C-16 VS Code extension (user-requested; source written, NOT built; needs CLI C-07)
- [ ] C-17 signed findings (optional)
- [ ] C-18 report section
- [ ] C-19 repo automation: hooks, CI, Docker (files written; not run — D-015)
- [x] C-20 shared leaf modules scaffold (errors, ids, config, logsetup, schema.sql, minimal CLI; offline tests pass 2026-11-28)
- [ ] C-21 aegis.exe (build files written; NOT built — D-015)
- [ ] C-22 landing page (template + generator written; NOT built — D-015)
- [ ] C-23 release workflow (written; NOT run — D-015)

## Blockers / notes
(date · role · blocker or note)

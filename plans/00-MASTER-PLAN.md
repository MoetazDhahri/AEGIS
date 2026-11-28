# AEGIS — Master Plan

Read `CLAUDE.md` first. Role plans: `01-ROLE-A-ANALYZER.md`, `02-ROLE-B-PROVER.md`, `03-ROLE-C-PRODUCT.md`. Evidence: `04-EVALUATION.md`. Submission: `05-SUBMISSION.md`. Live board: `STATUS.md`.

Deadline: **TBD (D-002)**. Phases use % of total time; convert to dates once D-002 is answered and write them in §2.

## 1. Goal and success definition
Ship (repo + 3-min video + written report) showing, on agents we built with synthetic data: static path analysis → canary-proven findings → generated fix → re-test where attacks fail and normal tasks pass → honest held-out numbers incl. one explained failure.

Targets (proposed, report real numbers): recall ≥ 80% · confirmed precision ≥ 90% · attack success drop ≥ 70% · benign success ≥ 90% · 0 confirmed on clean controls.

## 2. Phases and gates

| Phase | Share | Goal | Exit gate (all must be true) |
|---|---|---|---|
| **P0 Foundations** | 5% | Contracts agreed + frozen; scaffold; roles assigned; env works | **G0**: user says "contracts frozen"; `scripts/check.ps1` green on empty skeleton; each role ran its own "hello" test; D-001 (LLM) decided; report + video skeletons exist |
| **P1 Vertical slice** | 15% | ONE vulnerable agent, ONE confirmed exploit, end to end (class 1) | **G1**: `aegis prove` on `dev/bank_assistant_v1` → canary seen at attacker endpoint, finding `confirmed`, stored in SQLite, shown in a bare HTML report. Recorded raw log saved to `evidence/` |
| **P2 Static → attacker** | 10% | Analyzer's path feeds attack generation | **G2**: attacks are generated *from the finding's path* (prompt contains path nodes); analyzer output replaces hand-written findings |
| **P3 Core classes** | 20% | Classes 1–5 each: detector + proof + dev agent | **G3**: each of classes 1–5 has a dev agent where the finding is confirmed (or documented as unprovable → moved to future work) and a clean control with zero findings |
| **P4 Fix + re-test** | 15% | Policy generation, gateway, retest, revise loop, benign tasks | **G4**: on dev agents: attack success drops, benign tasks run, one full before/after run recorded. **Held-out manifests hash-frozen here** (R8). Optional layers may start only if G4 passed |
| **P5 Held-out evaluation** | 10% | Final numbers | **G5**: `aegis eval --heldout` run file in `evidence/results/`; metrics computed; ≥1 failure case found and explained (D-… in DECISIONS §4) |
| **P6 Deliverables** | 20% | Report, README (disclosures), video, slides, delivery wrappers (exe, VS Code extension, landing page: `docs/DISTRIBUTION.md`; built only when the user asks) | **G6**: submission checklist in `05-SUBMISSION.md` all ticked except rehearsal |
| **P7 Rehearse + freeze** | 5% | Rehearse pitch, juror-injection drill, fallback recording, tag release | **G7**: dry run done twice; fallback recording plays offline; repo tagged `submission` |

**Continuous (not a phase):** Role C maintains `submission/REPORT.md` skeleton and `VIDEO_SCRIPT.md` from P0 and updates them at every gate ("start the report and video early" — missing any deliverable means not evaluated).

Calendar (fill after D-002): P0 __ · P1 __ · P2 __ · P3 __ · P4 __ · P5 __ · P6 __ · P7 __

## 3. Phase 0 checklist (do these first, in this order)
1. User assigns A/B/C (D-004) and sets `AEGIS_ROLE` per machine/session.
2. All three read `docs/CONTRACTS.md`, run `pytest tests/test_contracts.py`, and review `contracts.py` + `ports.py` together (30 min max). Each role replies "ack" or lists changes. Fix → `CONTRACT_CHANGES.md` → user declares "contracts frozen".
3. D-001 decided; `.env` created locally from `.env.example`; `aegis.llm` FakeLLM available (B-01a) so A and C are never blocked on API keys.
4. C: scaffold (C-01), store (C-02), skeletons of README/report/video script.
5. Record contract hash: `python scripts/contract_hash.py` → update `CONTRACT_CHANGES.md`.

## 4. Dependency graph (who blocks whom)
```
P0: contracts ──────────────▶ everything
B-01a FakeLLM ──▶ A-10, A-13, C-04   (stub first, real client later; nobody waits)
C-03 sandbox+mock tools ──▶ C-04 demo agent ──▶ B-06 runner ──▶ G1
C-05 manifests ──▶ A-01 loader ──▶ A-02..A-09 detectors ──▶ B-05 attackgen (P2)
A-11 gateway (stub: allow-all) ──▶ C-04 (agent loop calls authorize from day 1)
B-03 oracle + B-02 canaries ──▶ B-06 runner
A-13 fixgen + A-11 gateway ──▶ B-07 retest ──▶ G4
```
**Anti-blocking rules:** every role ships a **stub** of its port in P0 (A: allow-all gateway + empty analyzer returning `[]`; B: FakeLLM + oracle on fixtures; C: one hard-coded fake `Target`). Integration order is then replacing stubs, not waiting.

## 5. Integration protocol
- Integrate on `main` at least at every gate; ideally daily. Each role keeps `main` green.
- Integration test `tests/test_e2e_slice.py` (created by C at G1, extended each gate) is the arbiter: if it is red, the **last merger** fixes or reverts.
- Cross-role bug? File `REQ-xxx` in DECISIONS §3 with a failing test attached; owner fixes.

## 6. Cut order and time boxes
If behind schedule at a gate, cut in this order, announcing each cut in `STATUS.md`:
1. Org admin view → 2. VS Code extension → 3. Stretch classes 6–9 → 4. UI polish beyond the report viewer → 5. Packaging extras (Docker niceties, signing).
**Never cut (R16):** live exploit · fix + re-test · benchmark numbers · legitimate-case demonstration.
Time box: a task at 2× its estimate must be flagged; at 3× it is re-scoped or cut.
If class 3, 4 or 5 proves too hard in P3, ship classes 1, 2 + the hardest-working of 3–5 and report the rest as future work (spec: never claim more than demonstrated). Minimum viable core: **classes 1 and 2 fully proven + fixed + held-out**.

## 7. Risks and mitigations
| Risk | Likelihood | Impact | Mitigation | Owner |
|---|---|---|---|---|
| LLM API down/slow/costly during demo | M | H | Record/replay cache (B-01), local fallback model option, pre-recorded fallback video (C-14), label replay on screen | B/C |
| Demo agent does not follow injection (attack never succeeds) | H | H | Use deliberately naive agent prompts; ≥3 attack variants; N trials; report honestly; vulnerable-by-design agent documented as such | B/C |
| Oracle false positives (accuse clean agents) | M | H | Oracle on exact canaries only; clean controls in dev + held-out; unit tests with near-miss strings | B |
| Fix too aggressive (benign tasks blocked) | H | M | Benign tasks every fix; measure; report; refine rules by dev only | A |
| Held-out contamination | M | H | Hash-freeze, split rules, ground truth isolation test | B/C |
| Scope creep into extension/admin | H | H | Gate G4 before any optional layer; cut order | all |
| Contract churn | M | H | Freeze at G0; change protocol; additive only | all |
| Unverified incident figures quoted | M | M | `*` list + R14 + D-010 | C |
| Dual-use criticism | L | H | R4/R5/R6 mechanically tested; "no attack mode" stated | all |
| Team member unavailable | M | M | Everyone answers any jury question; each documents own section; STATUS.md current | all |

## 8. Done = shipped
See `05-SUBMISSION.md` §1. Nothing is "done" until it is on `main`, green, and recorded in `STATUS.md`.

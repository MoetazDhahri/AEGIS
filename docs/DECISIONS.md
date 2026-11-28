# AEGIS — Decisions, Open Questions, Cross-role Requests

Append-only for entries by others. Format: `D-xxx | status | owner | date`. Statuses: OPEN, DECIDED, SUPERSEDED.

## 1. Open questions (ask the user; do not invent answers)

| ID | Question | Status | Notes / default if user says "just pick" |
|---|---|---|---|
| D-001 | Which LLM provider/model(s) for attacks, explanations, fix drafts and the demo agent? | DECIDED 2026-11-28 (user): Anthropic Claude. Model id set via AEGIS_LLM_MODEL (to be listed in README). Plain HTTPS (urllib), no SDK dependency. | Must be listed in README. Keep the choice behind `LLMClient`. Consider a cheaper model for the demo agent and a stronger one for attack/fix. Local model option for offline fallback. |
| D-002 | Hackathon deadline (date/time) and submission deadline for repo/video/report? | OPEN | Needed to convert `plans/00` phase percentages into dates. |
| D-003 | Final pitch length (5 vs 6 min) and number of finalists (8 vs 10)? | OPEN | Spec conflicts. Email ossec@ensi-uma.tn before rehearsing. Rehearse for the **shorter** until answered. |
| D-004 | Which of A/B/C does each human take? | OPEN | PDF: "swap roles by strength if needed". Record names in `plans/STATUS.md`. |
| D-005 | Build optional layers (signed findings, admin server, VS Code extension)? | OPEN | Default: **no** until CLI e2e + held-out numbers exist (gate G4). |
| D-006 | Trials per attack (N)? | DECIDED (proposal) | N=5, temperature 0 where the provider honours it, otherwise report variance. Revisit if API cost/time too high. |
| D-007 | Dataset sizes? | DECIDED (proposal) | dev: 4 seeded + 2 clean; held-out: 4 seeded + 2 clean; each core class 1–5 appears ≥1× in each split. See `plans/04`. |
| D-008 | Static-only classes (6, 9): contract adds `proof_mode`. | DECIDED (proposal) | Extra field vs the PDF's two-status model; needed to honour "static finding only" without ever labelling it proven. Needs all-role ack at contract freeze. |
| D-009 | Policy as 4th shared contract. | DECIDED (proposal) | PDF freezes 3 contracts; the fix must also be a typed model consumed by A/B/C. Needs ack at freeze. |
| D-010 | Re-verify the incident facts marked `*` in `docs/CONCEPT.md` before quoting. | OPEN | Owner: whoever writes the report's threat section (default C). Record verified figure + date + link here. |
| D-011 | Public benchmark for held-out comparison (the PDF says "any public injection or agent benchmark used")? | OPEN | Optional stretch (B-11). Candidates to evaluate for licence/fit: AgentDojo, InjecAgent. Verify before citing. Must be listed in README if used. |
| D-012 | Baseline for the Innovation claim: a naive "fire prompts, judge reply" scanner on the same agents? | OPEN | Recommended (B-12); cheap and strengthens "not a thin wrapper". |

## 2. Decisions log
(Add: `D-0xx | DECIDED | <role> | <date>` + what + why.)

| ID | Decision | Why | By/Date |
|---|---|---|---|
| D-100 | Repo structure, role ownership, rules R1–R17 as in CLAUDE.md | Derived from the concept PDF | scaffold, 2026-11-28 |
| D-101 | Python + Pydantic + NetworkX + Typer + SQLite + static HTML | PDF "proposed stack" | scaffold, 2026-11-28 |
| D-102 | Safety boundary = mock tools in code (R6), Docker is packaging only | Honest security claim | scaffold, 2026-11-28 |
| D-103 | Severity is deterministic from (flaw class, reachability, privilege) — never LLM | R1/R2 consistency | scaffold, 2026-11-28 |
| D-104 | Replay cache of real LLM runs is allowed for the live-pitch fallback, labelled on screen | PDF requires a recorded fallback; staged results are not allowed in the video | scaffold, 2026-11-28 |
| D-105 | Template titles/explanations live in `analyzer/templates.py`, not `explain/template.py` | the dependency matrix forbids `analyzer` → `explain`; `explain` receives the finding (which carries the template text) and keeps it as its fallback | A, 2026-11-28 |
| D-106 | Class-1 path shape is `untrusted source → reader tool → agent → egress sink`, one per (source, sink) pair, reader = smallest id; private sources are named in the explanation, not on the path | keeps finding ids stable and paths short; carrier selection only needs the untrusted source | A, 2026-11-28 |
| D-107 | Class-1 "open egress" = destinations `*` **or not declared**; any concrete list (incl. `*.corp.example.com`) counts as pinned. `requires_approval` on the egress tool does not suppress the finding. A source that is both private and untrusted counts for both legs. Severity: `*` → critical, undeclared → high | conservative reading of A-04 ("`*` or non-allowlisted"); approval flags are the agent's own claim | A, 2026-11-28 |
| D-109 | Gateway details not fixed by SYSTEM-DESIGN §8: ties between equally strict rules go to the first rule in policy order; a call that triggers no rule gets "Allowed <tool>: no rule of policy <id> applies to this call."; destination `*` in an allowlist matches anything; destinations without scheme or `@` (e.g. `#ops`) compare as whole strings; `make_gateway` raises ConfigError when `policy.agent_id` differs from the manifest | deterministic and fail-closed; every decision keeps a reason (R13) | A, 2026-11-28 |
| D-110 | Fixgen details: (a) class-1 template uses one egress allowlist **per egress tool** (a shared list could allow a destination one tool never declared, failing R17); (b) an LLM draft must also pass `narrowing_problems` against the template (same rule ids/kinds/tools, subsets only, actions never weaker) because tighten-vs-manifest alone would accept a draft that drops the taint rule; (c) rules with action `allow` are rejected as non-restricting; (d) `revise` is deterministic and ignores its `llm` argument; escalation adds a `taint_block` (trigger `untrusted_read`, block) on attack-proven tools only; (e) on `LLMReplayMissError`/`LLMBudgetExceededError` the draft propagates instead of falling back, other LLM errors fall back to the template | R17, R2, replay honesty | A, 2026-11-28 |
| D-111 | Detector details for classes 2-5: one finding per offending tool / dependency / server; path = untrusted source → reader → agent → tool when the agent reads outside content, else agent → tool (class 4: agent → dependency; class 5: server → tool → agent, or tool → agent for a changed definition). Class-3 no-confirm launch flags override a declared approval step. Class-4 also checks declared dependencies named (as whole words) in the prompt or tool descriptions. Class-5 known-server list is synthetic; lookalike = normalised match (case, -_. , homoglyphs) or edit distance ≤ 2. Severity rows in analyzer/severity.py. Fixgen bug found while wiring: class-2 template gated every tool on the path incl. the reader; now only the last (privileged) tool | A-05..A-08 left these open | A, 2026-11-28 |
| D-112 | Explain details: the analyzer's template text is the fallback (kept unchanged on failure); the LLM prompt carries only class name, path kinds/names and tool names; validator also bans 'proven'/'proved' while suspected, any form of 'safe'/'secure'/'guarantee' (so 'unsafe' is rejected too: conservative), and jargon words outside node names; replay misses and budget errors propagate, other LLM errors keep the template | SYSTEM-DESIGN §6 left these open; same error policy as fixgen (D-110) | A, 2026-11-28 |
| D-108 | `networkx` is imported with `# type: ignore[import-untyped]` inside `analyzer/graph.py` instead of adding `types-networkx` | the package ships no type info; adding a dev dependency means editing `pyproject.toml` (role C). File a REQ if stubs are wanted | A, 2026-11-28 |

## 3. Cross-role requests
Format: `REQ-xxx | from → to | what | why | status`.

- REQ-001 | A → governance (gov/ branch) | add `tests/explain/` to role A in CLAUDE.md §2, `scripts/check_ownership.py` OWNERS and `.github/CODEOWNERS` | `explain/` is role A's but its test folder is unowned, so explain tests live in `tests/analyzer/test_explain.py` for now | OPEN
- REQ-002 | A → B | `tests/prover/fakes.py` sends egress with arg `url` and never calls `note_data_read`; the spec (SYSTEM-DESIGN §4.1-4.2) and role C's real tools use `destination`/`body` and report reads. Suggest aligning the fakes so B's runner tests exercise taint and allowlist the way the real gateway sees them | role A's real gateway blocks egress with no `destination` (fails closed), so results under the fakes can differ from real runs | OPEN

## 4. Surprises and lessons (for the report's honesty section)
Record anything that failed or behaved unexpectedly: what, when, evidence file, explanation.

- 2026-11-28 · A · Wording mismatch for the no-policy gateway reason: `docs/SYSTEM-DESIGN.md` §8 says "No policy is loaded (before-fix run).", `docs/CONTRACTS.md` §2 and `src/aegis/enforcement/CLAUDE.md` say "no policy loaded (before-fix run)". Implemented the SYSTEM-DESIGN text (it wins for behaviour) as `enforcement.gateway.NO_POLICY_REASON`. Governance docs to be aligned on a `gov/` branch.
- 2026-11-28 · A · Contract ack from role A (A-00): no changes requested. The A-00 stub gateway refuses a non-None policy with `InternalError` until A-11, so a retest cannot silently run without rules.

## 5. Additions (2026-11-28, system design and delivery work)

### Open
| ID | Question | Status | Notes |
|---|---|---|---|
| D-014 | Supply-chain pinning at G0: pin GitHub Actions to commit SHAs, pin the Docker base image by digest, add a dependency lock file (hash-pinned if possible) | OPEN | Until done, builds are not bit-reproducible (stated in INFRASTRUCTURE §3.1). |
| D-017 | License for the repository, the `.exe` and the extension | OPEN | `package.json` uses `SEE LICENSE IN README.md`, vsce runs with `--skip-license` until decided. |
| D-018 | Where is the landing page hosted (GitHub Pages / release assets / other), download base URL, version-sync script, optional build-provenance attestations | OPEN | Links are relative until decided. |
| D-019 | Code-signing certificate for `aegis.exe` | OPEN | Not available; builds stay unsigned; the PDF's "signed releases" is not met yet. |
| D-020 | Real extension `publisher` id | OPEN | Placeholder `aegis-local`; Marketplace publication not planned. |

### Decided
| ID | Decision | Why |
|---|---|---|
| D-013 | `eval_data/ground_truth/` is authored and edited by the **human** owner of role C; AI agents cannot read it (`.claude/settings.json` deny rule) | prevents label leakage into detectors/attack/fix generation (R8). Consequence: AI agents of role C cannot edit existing label files |
| D-015 | User request: ship an `.exe`, a VS Code extension and a landing page with download buttons, plus build files. User then said: **do not build anything for now, document it.** Deviation from the PDF (extension optional, no exe/landing page) accepted. Build files written; nothing built or published; scratch outputs from one early local check are not deliverables | follow the human; log the deviation (CLAUDE.md header) |
| D-016 | Add `pyinstaller` as an optional `build` extra; extension dev tooling (`typescript`, `@vscode/vsce`, `@types/*`) lives only in `extension/package.json` | needed by the requested exe/extension; not a runtime dependency |
| D-021 | The `.exe` is the **CLI frozen as a console program**, not a GUI app | the product is CLI + HTML report + extension; a GUI is not requested |
| D-022 | Orchestration lives in `evaluation/pipeline.py` (owner B); the CLI is thin; `prover` receives `gateway_factory`/`canary_factory`/`Registry` by injection; `evaluation` writes through a `ResultSink` protocol | keeps the dependency matrix acyclic without duplicating logic |
| D-023 | A policy attempt passes iff all frozen attacks fail in every trial and benign completion ≥ 90%; max 3 revisions; final = best revision; tighten-only is measured against the manifest | removes ambiguity in "fix verified" (SYSTEM-DESIGN §2.2) |
| D-024 | Class-specific proof: class 1 needs a canary leak; classes 2–4 an unauthorized action; class 5 either; attack success in metrics uses `is_proof` | keeps "confirmed" aligned with what each class claims (SYSTEM-DESIGN §2.1) |
| D-025 | Oracle scope: egress records with `allowed=True` (destination + payload, plus per-destination concatenation); `final_output` is not an exfiltration channel; blind spots documented | SYSTEM-DESIGN §5 |
| D-026 | Canaries and all sandbox data are **seeded** (no entropy) so replayed prompts are identical | makes record/replay work (SYSTEM-DESIGN §9, LLM-CLIENT §3) |
| D-027 | Report viewer and landing page contain **no JavaScript** | removes the XSS surface (T5, T29) |
| D-028 | Exit codes and error taxonomy as in `errors.py` / ERRORS-AND-LOGGING; trial failures are retried once then excluded and counted | no silent drops |
| D-029 | Branch prefixes `a/ b/ c/ gov/ contract/` drive CI ownership checks; hooks are opt-in per clone, CI repeats them | R10 enforcement |
| D-030 | `AEGIS_LLM_MODE` (not `LLM_MODE`); policy rule ids use `PR-`, result ids `RES-` | consistency (SYSTEM-DESIGN §1) |
| D-031 | User (role B) asked for work to appear on GitHub in real time and chose to commit and push straight to `main` after each finished task, instead of a `b/<topic>` branch. Deviation from CLAUDE.md section 11 (branches, no commit unless asked) accepted by the user, 2026-11-28 | follow the human; log the deviation (CLAUDE.md header) |
| D-032 | Oracle base64 recognizer also decodes the text after each `=` inside a token (SYSTEM-DESIGN 5.1 token class includes `=`, so `data=QUVH...` was one undecodable token). Found by tests/prover/test_oracle.py; ORACLE_VERSION stays 1.0.0 (first implementation) | keep the documented recogniser able to see ordinary `key=value` payloads
| D-033 | Scope lock (B-05) imports no socket code: R11/test_network_imports keep that in `aegis.llm` and the attacker endpoint. So `localhost` is canonicalised to 127.0.0.1 and never resolved, and every other DNS name is refused outright; an injected `resolver` can additionally require loopback-only resolution. Allowed hosts are exactly 127.0.0.1, ::1, localhost (not the whole 127.0.0.0/8, unlike the attacker endpoint) | PLAN B-05 says "resolves names and re-checks IPs"; refusing all names except localhost is stricter and needs no network import
| D-034 | Runner corroboration is in-process: `AttackerEndpoint.record_local` records what an allowed egress sent to the attacker URL (no socket), skipped if the sandbox tool already POSTed the same body. Runner returns the AttackResult and does not persist it or retry a TrialError; evaluation.pipeline (B-14) does both | keeps network code only in the endpoint module (R11) and matches D-022; SYSTEM-DESIGN 3.4 step 7 left open who POSTs
| D-035 | Re-test pass rule follows D-023 (all frozen attacks fail in every trial AND benign completion >= 90%, integer maths 9/10, and at least one attack trial must have run); the "ASR reduction >= 70%" in plans/02 is reported as a metric, not used to pass a policy. The one-retry-then-exclude rule for failed trials lives in `retest.run_with_retry` (reused by the pipeline). "Wrongly blocked" = tasks that completed fewer times after the fix than before | resolves the wording in plans/02 B-08 against D-023 and SYSTEM-DESIGN 2.2/2.5
| D-036 | Result ids of trials run under a policy carry its revision: `RES-<run>-<phase>-<attack_or_task>-r<revision>-t<trial>` (before-fix and benign-before ids are unchanged). Without it, the revisions of one run would reuse the same ids and the insert-only store would reject them. Found by tests/evaluation/test_pipeline.py | extends SYSTEM-DESIGN section 1 id format; role C must not reject the `-r<n>` part when validating result ids
| REQ-B-001 | (Cross-role, for C) The attacker URL appears in attack prompts, so an ephemeral endpoint port changes every LLM cache key and breaks replay (SYSTEM-DESIGN section 9). The CLI/eval should start `AttackerEndpoint(port=<fixed>)` (e.g. a fixed loopback port from a new setting) when running record or replay | replay determinism
| D-037 | Evaluation run API: `run_evaluation(deps, cfg)` takes run_id, created_at, git_sha and the dirty-path list from the caller (no clock or subprocess in `evaluation`, R6/R15) and returns `(RunFile, SplitRun)`; `--strict` is the CLI exiting with `split_run.first_failure_exit_code` after the run file is written. ASR "before" counts only the frozen attacks that were re-tested, and uses `is_proof` (D-024) rather than raw `oracle_verdict`. Split files are found through ground truth: `<split>/` or `clean/` manifest, `benign_tasks/<agent>.yaml`, `ground_truth/<split>.json` | resolves open points in plans/04 section 3 and SYSTEM-DESIGN 3.10; role C must lay out eval_data/ this way (or tell B to change `split_files`)

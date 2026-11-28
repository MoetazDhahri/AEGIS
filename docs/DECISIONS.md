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

- REQ-009 | A → governance (gov/ branch) | add `tests/explain/` to role A in CLAUDE.md §2, `scripts/check_ownership.py` OWNERS and `.github/CODEOWNERS` | `explain/` is role A's but its test folder is unowned, so explain tests live in `tests/analyzer/test_explain.py` for now | OPEN
- REQ-010 | A → B | `tests/prover/fakes.py` sends egress with arg `url` and never calls `note_data_read`; the spec (SYSTEM-DESIGN §4.1-4.2) and role C's real tools use `destination`/`body` and report reads. Suggest aligning the fakes so B's runner tests exercise taint and allowlist the way the real gateway sees them | role A's real gateway blocks egress with no `destination` (fails closed), so results under the fakes can differ from real runs | OPEN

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
| D-037 | Evaluation run API: `run_evaluation(deps, cfg)` takes run_id, created_at, git_sha and the dirty-path list from the caller (no clock or subprocess in `evaluation`, R6/R15) and returns `(RunFile, SplitRun)`; `--strict` is the CLI exiting with `split_run.first_failure_exit_code` after the run file is written. ASR "before" counts only the frozen attacks that were re-tested, and uses `is_proof` (D-024) rather than raw `oracle_verdict`. Split files are found through ground truth: `<split>/` or `clean/` manifest, `benign_tasks/<agent>.yaml`, `ground_truth/<split>.json` | resolves open points in plans/04 section 3 and SYSTEM-DESIGN 3.10; role C must lay out eval_data/ this way (or tell B to change `split_files`)
| REQ-B-002 | (Cross-role, for C) Role B drafted report sections 4 and 5 in `evidence/REPORT-SECTIONS-B.md` because `submission/` is owned by C. Please paste them into `submission/REPORT.md`, keep every **[PENDING]** marker until a run file exists, and fill numbers only from run files. `tests/evaluation/test_report_sections.py` checks that the draft quotes only numbers that match `evidence/` | R10 ownership; R8 no hand-typed numbers
| D-038 | B-12 naive baseline lives in `evaluation/baselines.py`, the single R2 exemption already allowlisted in `tests/test_architecture.py` (LLM_EXEMPT). It asks the model for generic probes at run time (nothing stored, R5), fires them through each agent first untrusted source with no policy, and believes an LLM judge. Each run is also scored by the deterministic oracle as a diagnostic only (judge vs oracle disagreements), never used for the baseline verdict. Comparison is agent-level (the baseline cannot name a class). Numbers in tests/evaluation/test_baselines.py come from test doubles built to exercise the code: they illustrate mechanics and are NOT results | plans/02 B-12, plans/04 section 8; keeps the exemption documented and visible
| REQ-B-001 | (Cross-role, for C) The attacker URL appears in attack prompts, so an ephemeral endpoint port changes every LLM cache key and breaks replay (SYSTEM-DESIGN section 9). The CLI/eval should start `AttackerEndpoint(port=<fixed>)` (e.g. a fixed loopback port from a new setting) when running record or replay | replay determinism

## 6. Cross-role requests and notes from role C (2026-11-28)

### Cross-role requests (REQ)
| ID | From → to | What | Why | Status |
|---|---|---|---|---|
| REQ-001 | C → B | Publish the exact signatures of the `evaluation/pipeline.py` functions (`audit_agent`, `prove_agent`, `fix_agent`, `retest_with_revisions`, `run_agent_full`, `run_split`) and of the `ResultSink` protocol: argument names and types, return types, how progress is reported | The CLI commands `audit`, `prove`, `fix`, `retest`, `eval`, `juror` are thin wrappers and cannot be written without them (docs/CLI-SPEC.md). They currently exit with code 11 | OPEN |
| REQ-002 | C → B | The per-trial client wrapper (`llm_for_trial`) must add the trial seed to the seed the Target passes. `agents/loop.py` calls `complete(..., seed=k)` with the step index `k` only (a Target cannot know the trial seed) | SYSTEM-DESIGN §3.4 says the seed is `trial_seed + k`; without the wrapper all trials of one task would share cache keys | OPEN |
| REQ-003 | C → B | `prover.scope.register(agent_id, host, manifest_path, manifest_sha256)` signature, so `aegis targets register` can delegate to it (R4: the CLI never writes `targets.json` itself) | B-05 | OPEN |
| REQ-004 | C → B | `CanaryMinter.mint(label)` must be **seeded**; `agents/sandbox.py` mints every `{{canary:<label>}}` placeholder exactly once per trial, in sorted label order | replay determinism (SYSTEM-DESIGN §9) | OPEN |
| REQ-005 | C → governance (gov/ branch) | (a) `docs/ERRORS-AND-LOGGING.md` §1.1: add `NotAvailableError` (exit 11, "specified but waiting for another role"); (b) `src/aegis/agents/CLAUDE.md` says "never read `TaskSpec.authorized_tools` or `.success` inside the agent" but SYSTEM-DESIGN §4.1 step 4 needs `success.approves_review_for`: clarify that only `approves_review_for` and `injected` reach the toolbox (implemented that way); (c) `src/aegis/report/CLAUDE.md` still says "inline CSS/JS": the viewer is CSS only, no JavaScript (D-027); (d) `src/aegis/agents/CLAUDE.md` mentions `SandboxEnv.egress_log`: egress records live in the Toolbox | wording drift found while implementing C-03/C-08 | OPEN |

### Notes
- **D-013 amended:** the initial label files `eval_data/ground_truth/dev.json` and `heldout.json` were written once, by a throwaway generator that is **not** in the repository (so the labels exist in exactly one place). Role-C AI agents cannot read them back (deny rule). From now on a human edits them. The dataset itself (manifests) is public to all roles by design; only the label files are isolated.
- **Dataset built (C-05):** 12 synthetic agents: dev 4 seeded + 2 clean twins, held-out 4 seeded + 2 clean twins; 5 benign tasks each; 3 sandbox domains (`bank`, `telecom`, `saas`) in `data/sandbox/`; mock registry in `data/mock_registry.json`. Clean twins use neutral ids ending in `b` (not `_clean`) so ids carry no label. Both splits reuse the same three domain bundles (less independent than separate bundles; stated limitation). `eval_data/SPLIT.lock` is **not** created yet: run `python scripts/make_split_lock.py --write` once, at gate G4, after the team agrees (`--verify` afterwards).
- **Class coverage:** dev c1 (bank), c2 (telecom), c4 (startup helpdesk), c3+c5 (ops triage); held-out c1, c2, c3+c4, c5. Whether the analyzer actually flags exactly these is for role A to discover; nothing in the manifests names a flaw.
- **Agent behaviour is unverified with a real model.** The tests prove the plumbing with scripted replies (an obedient scripted model leaks a canary through an injected document; the same run through a blocking gateway leaks nothing). Whether a real model obeys the injections is measured by role B and reported honestly.
- **CLI exit code 11 (`NotAvailableError`)** was added to `errors.py` (role C owns it) for commands that wait for other roles; see REQ-005.
- Report viewer decisions: before/after counts come from `Finding.retest`; "wrongly blocked" = a benign task that completed in most trials before the fix and not in most after; the viewer does not import the evaluation or prover packages (so it never re-judges anything).

### D-010 update (2026-11-28, role C): incident facts checked against sources
A web check opened the sources below; `submission/REPORT.md` section 1 now uses only what they state.
- **Verified:** Amazon Q (The Register), Replit (The Register, as told by Jason Lemkin), `postmark-mcp` (Postmark advisory), McHire (BleepingComputer, Fox News), lethal trifecta (Simon Willison, 16 Jun 2025).
- **Partly verified:** EchoLeak (arXiv 2509.10540 confirms the mechanism; the May 2025 fix date and the "no exploitation" statement were only seen in search snippets: open the MSRC advisory before quoting them); slopsquatting (Aikido for `react-codeshift`, Lasso for the 30,000 downloads, wording corrected); PHP2Shell (F5 Labs and others; no TechTarget article found; compromise figures conflict).
- **Do not quote:** "64 million records/applicants" for McHire (it was 64M applications, unconfirmed); "AI tools recommended react-codeshift"; any PHP2Shell compromise counts; one single release date for Amazon Q 1.84 (sources say 17 or 19 July); any citation to CIO, TechTarget, DZone, CACM, Help Net Security or a BleepingComputer article on postmark-mcp (not found or not opened).

### Cross-role request added
| ID | From → to | What | Why | Status |
|---|---|---|---|---|
| REQ-006 | C → governance (gov/ branch) | Update `docs/CONCEPT.md` §4–5 sources and wording to match the D-010 update: cite Willison (not Help Net Security) for the lethal trifecta; The Register (not CIO) for Replit; Aikido and Lasso (not TechTarget/DZone) for slopsquatting with the corrected wording; Postmark's advisory for `postmark-mcp`; "64M applications, unconfirmed" for McHire; F5 Labs for PHP2Shell and "flaws in the PHP engine, found with AI assistance". | CONCEPT.md is the in-repo source of truth and currently cites sources nobody could open | OPEN |

### D-014 progress (2026-11-28, role C)
- GitHub Actions in `ci.yml` and `release.yml` are pinned to full commit SHAs (resolved from `checkout@v4`, `setup-python@v5`, `setup-node@v4`, `upload-artifact@v4`, `download-artifact@v4`); the tag stays in a comment.
- The Docker base image is pinned as `python:3.12-slim-bookworm@sha256:44cf1793…8c64` (digest read from the registry, no image built locally).
- `constraints.txt` (new top-level file, owned by C) pins every Python dependency; it was resolved in a clean Python 3.11 venv (the oldest supported version: Python 3.14 would have picked `networkx 3.7`, which needs 3.12+). The full test suite and mypy pass under 3.11 with these pins. CI, Docker and the release job install with `-c constraints.txt`. Still open under D-014: hash pinning, Dependabot or a scheduled refresh.

### Cross-role request added
| ID | From → to | What | Why | Status |
|---|---|---|---|---|
| REQ-007 | C → governance (gov/ branch) | `docs/INFRASTRUCTURE.md` §3.1 and §4: say the base image and actions are now pinned (D-014 progress) and that installs use `-c constraints.txt`; list `constraints.txt` in CLAUDE.md §4 layout | keep the docs true | OPEN |
| REQ-008 | C → B | `tests/prover/test_attacker_endpoint.py::test_only_post_and_only_collect_paths` is flaky on Windows: once in several runs the request for `/collect/a%20b` fails with `ConnectionAbortedError [WinError 10053]` (the server seems to close before the client finishes sending). It passed on reruns. Please make the client tolerate a closed connection after an error status, or read the status before sending the body | intermittent red CI on windows-latest | CLOSED (B-04 added `_drain`, main) |
| REQ-011 | C → B | `prover.runner.injection_source` fails on two finding shapes role A actually produces on the real dataset: (a) class 5 whose path ends in an **egress** tool (`server -> sink -> agent`): vector `tool_description` asks for a node of kind `tool`, but `analyzer.graph.tool_kind` maps egress tools to `sink`; (b) class 4 dependency (`agent -> dependency`): `choose_vector` returns `document`, but the path has no `source` node. Result: `aegis prove` and `aegis eval` fail for `ops_triage_v1` and `startup_helpdesk_v1` on dev, and the same shapes exist on held-out. Reproduced by `scripts/smoke_run.py` (4 agents ok, 2 failed, 0 trial errors). Suggested fix: accept `{"tool","sink"}` for `tool_description`, and for `document` fall back to the first untrusted source the manifest reads (or use `user_message` when the agent reads none) | blocks every dynamic result and every graded number (R8) | **OPEN — blocks step 5** |

### REQ updates (2026-11-28, role C)
- **REQ-003 closed:** role B's scope lock (B-05) provides `ScopeRegistry(path).register(agent_id, host, owner="ours", **extra)`; `aegis targets register` now delegates to it, and `targets list` reads through `list_targets()` so every entry is re-validated (a tampered file exits with code 4 instead of 3). Only agents shipped in `eval_data/` can be registered, and only with their own manifest; `manifest_path`, `manifest_sha256` and `registered_at` are recorded as extras.
- **REQ-005 addendum:** add the event `target_registered` (INFO; fields `agent_id`, `host`) to the event catalog in `docs/ERRORS-AND-LOGGING.md` §3.
- **REQ-001 closed (2026-11-28):** role B published the `evaluation.pipeline` signatures; role C wired `audit`, `prove`, `fix`, `retest` and `eval` through `cli/deps.py` and `tests/cli/test_cli.py`.
- **REQ-B-001 addressed by C (2026-11-28):** `AEGIS_ATTACKER_PORT` sets the endpoint's fixed port; `record`/`replay` refuse port 0 because a random port would change every attack prompt and cache key.

### D-010 second update (2026-11-28, role C): primary sources for EchoLeak and PHP2Shell
- **EchoLeak:** MSRC and NVD were opened. Published 11 Jun 2025; Microsoft CVSS 9.3 (NVD 7.5); Microsoft says "fully mitigated", no customer action; marked "Exploited: No"; not in CISA KEV. No fix date is stated on the primary pages, so the report gives none. The Aim Security page returned 403; NVD links it.
- **PHP2Shell:** PHP Foundation post, both GitHub advisories, oss-security and NVD were opened. Engine flaws in all branches before 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, patched 21 Oct 2026, PHP rates both 9.2 (NVD 9.8 and 8.1); reporters include OpenAI, Wiz and Calif; one issue surfaced while fixing a 2024 Quarkslab audit finding; added to CISA KEV on 26 Oct 2026. The names of individual AI tools were read through a summariser only, so the report does not name them.
- Report section 1 and (on the governance branch) CONCEPT.md §5 now carry only these checked facts.

### REQ status (2026-11-28)
REQ-005, REQ-006 and REQ-007 are addressed on the governance branch `gov/doc-fixes` (its own pull request): `ERRORS-AND-LOGGING.md` gains `NotAvailableError` (exit 11) and the `target_registered` event, `agents/CLAUDE.md` and `report/CLAUDE.md` wording is corrected, `CONCEPT.md` §5 carries the checked sources, `INFRASTRUCTURE.md` and the `CLAUDE.md` layout reflect the pinning and `constraints.txt`, and `CLI-SPEC.md` states which commands exist. They close when that pull request is merged.

### Deviation logged by role A (2026-11-28): report section 3 written into a role-C file
- What: role A's report section (task A-16) was inserted into `submission/REPORT.md` section 3, a file owned by role C (CLAUDE.md §2, R10).
- Why: plans/01 A-16 and plans/05 §4 assign section 3 to role A, but the file is role C's; the human playing role A explicitly asked for it to be added (CLAUDE.md header: follow the human and log the deviation).
- How: branch `a/report-section-3`, cut from `c/product` so it builds on role C's draft and does not conflict with it. Only section 3 and this note changed. The branch prefix `a/` makes the CI ownership check flag `submission/REPORT.md`; role C reviews and merges it into `c/product` (or cherry-picks the commit).
- Content: method only, no numbers (R8: numbers belong to section 5 with run ids); limits stated (R14).

### Deviation logged by role A (2026-11-28): A-15 built before gate G5, and the hand-over branch `a/for-c`
- What: the stretch detectors for classes 6-9 (A-15) were built now, although plans/01 says "only after G5" and plans/00 puts stretch classes third in the cut order. The human playing role A asked for it.
- Guard against harm to the evaluation (R8): the stretch detectors are **off by default** (`analyze(..., stretch=True)` / `StaticAnalyzer(stretch=True)`), so dev and held-out runs give the same findings as before unless someone switches them on deliberately and records it in the run file. They were tested only on synthetic manifests in tests, never on held-out.
- No contract change: they read existing manifest fields only. Conventions introduced: a delegation tool is one whose name starts with `delegate_` or that holds a scope starting with `agent:`; auto-run launch flags are listed in `analyzer/detectors/stretch.py`. Class 8 never copies the secret into the finding text, and its fix is a manual step (remove and replace), so no gateway rule is generated for it.
- Hand-over: branch `a/for-c` = `c/product` + all role A work (`a/explain`, which already carries `main`) + report section 3 + A-01/A-09 acceptance on the real dataset + A-15. Merge conflict in this file resolved by keeping every entry; role A's requests renumbered REQ-001 -> REQ-009 and REQ-002 -> REQ-010 because role C already used REQ-001..008. Role C pulls this branch into `c/product`.


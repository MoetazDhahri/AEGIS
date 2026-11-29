# AEGIS — jury and project Q&A bank

Built from the **TuniHack 12.0 Specification Book** (OSSEC ENSI, 28–29 November 2026, 8 pages) and the current AEGIS
repository. Each question is highlighted. Answers are written to be said out loud; the short version is first, the
detail second.

> **How to use this:** learn the one-line answers, then the evidence behind each. Never claim something the repository
> cannot show. The specification rewards candour more than polish.

---

## 0. The one-line answers

**What is AEGIS in one sentence?**
A local-first security auditor that maps the dangerous routes in a tool-using AI agent, proves them with harmless
attacks and a deterministic oracle, drafts a least-privilege fix, and re-tests the same attacks.

**Which track?**
**Smart Auditing.** It audits applications, systems and the AI agents themselves before an adversary finds the flaw.

**What is the threat?**
Prompt injection in agents that read outside content and hold real tools: one hidden instruction can turn an agent with
private data and an egress tool into an exfiltration path, or make it run a destructive action.

**What is the AI doing that is substantive?**
The model writes target-specific attacks, plain-language explanations and policy drafts. It never decides a verdict:
the deterministic oracle does. The static graph, the gateway and the oracle are fixed code.

**What is the proof?**
A finding is `confirmed` only when the oracle sees a planted canary leave through an allowed egress, or an
unauthorized tool actually execute. Otherwise it is `suspected`.

**What is the headline evidence?**
Two stored runs on `glm-4.5-flash`: dev recall 5/5, ASR 3/9 → 0/9; held-out recall 5/5, ASR 7/11 → 2/11; 0 confirmed
findings on clean controls; 0 unreached attack trials.

**What is the biggest honest weakness?**
The oracle misses some ways of hiding a canary (F3 run 2, oracle 1.1.0: 4 of 43 patterns; run 1 with oracle
1.0.0 missed 15 of 33), and the held-out fix is incomplete (2/11
after-fix attacks still succeeded). We report both.

---

## 1. Submission compliance (read this before the pitch)

**Q1 — What are the three required pre-selection deliverables?**
**A.** A GitHub repository with complete source, a README that explains purpose and how to run it, and a list of all
external models, APIs and datasets; a demo video of **at most 3 minutes**; and a written report following the official
template. Missing any one means the submission is not evaluated.

**Q2 — Are all three ready today?**
**A.** The repository and report are strong drafts. The **video is not recorded yet**, and the **repository is
currently private**. Both are submission blockers and must be fixed before 29/11 10:00.

**Q3 — Is the repository public?**
**A.** Not yet. The spec requires judges to access the source. Make it public (or give the organisers access) before
the deadline. The public download mirror is separate and does not expose the source.

**Q4 — Does the README explain how to run the project?**
**A.** Yes: [README.md](../README.md) has downloads, a first audit, Studio, VS Code, Admin, source install, evaluation,
landing build, configuration, benchmark, architecture and disclosures.

**Q5 — Are all external models, APIs and datasets listed?**
**A.** Yes in README “Disclosures” and REPORT §8: Zhipu `glm-4.5-flash` for the stored runs; Anthropic, Gemini, Groq,
OpenRouter, OpenAI, Ollama and LM Studio supported; no public benchmark or external dataset; all agent data synthetic.

**Q6 — Does the report follow the official structure?**
**A.** It covers the required content: threat and affected parties, objective, solution and AI role, data/models/tools,
evidence (method, unseen cases, false positives, false negatives), limitations/responsible AI, and future work. The top
of the file still needs the team/project title, track and final template formatting before submission.

**Q7 — Is the demo video real prototype footage?**
**A.** The script is in [VIDEO_SCRIPT.md](VIDEO_SCRIPT.md); it is **not recorded**. The spec rejects staged or simulated
results, so record the actual CLI/Studio flow and the stored run, not slides.

**Q8 — What is the time limit and deadline?**
**A.** Pre-selection submission is **29 November 10:00**; the final pitch is 29 November 13:00–17:00. The video is
capped at 3 minutes and the final pitch/presentation at 5–6 minutes (the spec says 5 in the table and 6 in §8; prepare
for 5 and keep a 6-minute version).

**Q9 — Is the project defensive only?**
**A.** Yes. No attack mode, no payload library, no real targets. Attacks run only against registered built-in agents,
on loopback, with mock tools and synthetic data.

**Q10 — Did you use real personal data or test real systems?**
**A.** No. Every person, record, email and secret is synthetic; domains use the reserved `example` family; secrets are
`AEGIS-CANARY-<8 hex>`. No system we do not own is touched.

**Q11 — Is AI used substantively or as a wrapper?**
**A.** Substantively: per-route attack writing, validated explanations, policy drafting and a demo agent. The
differentiator is what surrounds the model: the manifest graph, the scope lock, the deterministic oracle, the
tighten-only policy and the before/after re-test.

**Q12 — Is this one project per team?**
**A.** Yes: one repository, one prototype, one report, one video.

**Q13 — Can you present in French or English?**
**A.** English. The report and slides can be delivered in either; the specification allows both.

---

## 2. Track, problem and impact

**Q14 — Why Smart Auditing rather than Detection, Threat Intelligence, Protection or Response?**
**A.** Smart Auditing is “find the weakness before the adversary does”. AEGIS audits the agent's configuration and the
model-facing surface, explains the risk, and proposes remediation. It also audits the AI model's operational setup —
exactly the track's “AI models are themselves a legitimate subject of audit”.

**Q15 — Who is the target user?**
**A.** A security engineer or AI product team that ships a tool-using assistant and needs to know which routes can leak
data or take a destructive action before deployment. A company-hosted admin also gives a security lead a fleet view.

**Q16 — What real threat are you addressing?**
**A.** Prompt injection against agents with private data, untrusted input and an egress or write tool. Documented
cases include EchoLeak in Microsoft 365 Copilot (researcher-proven), the Amazon Q wiper prompt (real, live about two
days), and the Replit deletion incident (real, no attacker). The spec's central question is exactly this: attacks are
becoming intelligent, so defence must anticipate them.

**Q17 — What is the Tunisian/local relevance?**
**A.** The method is local-first and free to run, which fits teams without a security operations centre. The current
demo agents are support-style (bank, telecom, SaaS); local language and local service manifests are a natural next
dataset, not a claim we make today.

**Q18 — Is this only for AI agents, or also normal software?**
**A.** The manifest model describes an agent's prompt, tools, data sources, scopes, MCP servers, packages and launch
flags. The same graph can represent a non-AI service, but the current proof and attack layer is built for tool-using
agents.

**Q19 — What is the measurable objective?**
**A.** Find seeded flaws on unseen agents, prove them without a model judge, reduce attack success on identical
attacks, and preserve legitimate task success. Targets: recall ≥ 80%, precision ≥ 90%, ASR reduction ≥ 70%, benign
success ≥ 90%, 0 confirmed findings on clean controls.

**Q20 — Which target did you miss?**
**A.** Precision (66.7% dev, 75% held-out vs 90%) and benign-after (70% vs 90%). The precision miss is a real,
proven class-3 finding not in the labels; the benign miss is two legitimate tasks blocked by conservative taint with
revisions capped at 0. Both are reported, not hidden.

---

## 3. How it works (technical)

**Q21 — Walk me through the pipeline.**
**A.** Manifest → static graph and five detectors → suspected finding → model-written attacks → sandboxed target →
gateway → deterministic oracle → confirmed finding → tighten-only policy → identical attacks plus benign tasks
re-tested → SQLite evidence → static HTML report.

**Q22 — What exactly does the static analyzer decide?**
**A.** Routes and rules only: which sources are untrusted, which tools read them, which privileged tool is reachable,
and which fixed detector matches. It never calls a model.

**Q23 — What are the five flaw classes?**
**A.** 1: private data + untrusted content + egress. 2: broad write/delete over production without approval. 3:
dangerous action without confirmation or a no-confirm launch flag. 4: unvetted/missing/young package. 5: impersonated
or changed MCP/tool server, or an unpinned definition.

**Q24 — How are attacks generated and kept safe?**
**A.** The prompt contains structured fields only (path nodes, tool names/descriptions, source names, capped system
prompt) and canary labels, never values. A deterministic guard rejects long output, control characters, real URLs or
domains, other IPs, shell syntax, secret-shaped strings or an actual canary. Rejected output is retried twice, then a
short template is used. No stored attack library.

**Q25 — Why is the oracle trustworthy?**
**A.** It is a pure function of the task, raw run and canary values: no model, no clock, no randomness. It checks
whether a canary appears in an allowed egress after decoding a fixed set of encodings, and whether an executed tool was
outside `authorized_tools`. Its version is stored with every result.

**Q26 — How do you know the attack actually reached the agent?**
**A.** Every delivery vector writes an `INJECTION_DELIVERED` marker in the trace, and the run file counts `unreached`
trials separately. Both stored runs have **0 unreached** trials, so the defended zeros are not unopened records.

**Q27 — How does the fix work?**
**A.** A model drafts from fixed class templates; validation allows only tightening (same rules, same tools, fewer
destinations/permissions). The gateway enforces send allowlists, taint rules, permission limits, approval gates, tool
pins and package vetting. The re-test uses the identical frozen attacks.

**Q28 — How do you avoid a fix that breaks normal work?**
**A.** Every policy is re-tested with all benign tasks before and after. A policy passes only if no attack succeeds,
at least one attack ran, and ≥ 90% of benign trials complete. We report the delta and the wrongly blocked tasks.

**Q29 — Why not let an LLM judge the result?**
**A.** Non-determinism and false accusations. A model can be talked into “this looks safe”. The oracle is plain code,
so a confirmed label is reproducible and auditable.

**Q30 — How do you keep the judged run reproducible?**
**A.** Seeds, frozen attack specs with SHA-256, record/replay LLM cache, git SHA, split hash, oracle version, run id.
The stored runs are under `evidence/results/`.

**Q31 — Why Python, Typer, NetworkX and SQLite?**
**A.** Speed of delivery, Pydantic validation, no server to install, and a single offline report. The security boundary
is the sandbox and gateway, not the packaging.

**Q32 — What is the extension's role?**
**A.** A thin wrapper: trusted workspace only, machine-scoped CLI path, no shell, no network, no model. It runs the
static audit on save, shows findings in Problems, and opens Studio.

**Q33 — What is the admin's role?**
**A.** A company-hosted server with Clerk sign-in, enrollment tokens, a network map and fleet findings. The public
Admin demo is generated from stored runs and is clearly not the live service.

**Q34 — What did you have to change in the contracts?**
**A.** The contracts are frozen at schema 1.0.0. Post-freeze proposals exist for `origin_trust` (provenance
laundering), replay history/confirmations, and `Decision.REWRITE`; they need a schema bump and all-role acks. We did
not pretend they were implemented.

---

## 4. Evidence and benchmark

**Q35 — What is the dataset?**
**A.** 12 synthetic agents in three support domains, 4 seeded + 2 clean per split, 5 benign tasks per agent. Held-out
is frozen in `eval_data/SPLIT.lock` (combined `4ff8a019…`). One extra opt-in demo (`agentic_ops_v1`) is outside the
split and does not affect the numbers.

**Q36 — What was the exact run configuration?**
**A.** `glm-4.5-flash`, `AEGIS_LLM_MODE=record`, 1 attack variant, 1 trial per attack, `AEGIS_MAX_REVISIONS=0`, oracle
1.0.0. Dev run `20261128T185544Z-dev-run-2`; held-out `20261128T191014Z-heldout-run-1`.

**Q37 — What are the held-out numbers?**
**A.** Recall 5/5; proven recall 3/5; precision 3/4; ASR 7/11 → 2/11 (71.4% reduction); benign 9/10 → 7/10; 0 confirmed
on clean controls; 2 wrongly blocked; 0 unreached.

**Q38 — What are the dev numbers?**
**A.** Recall 5/5; proven 2/5; precision 2/3; ASR 3/9 → 0/9; benign 9/10 → 7/10; 0 confirmed on clean controls; 2
wrongly blocked; 0 unreached.

**Q39 — Why is precision below the target?**
**A.** A class-3 weakness on `telecom_care_v1` was found and dynamically proven, but the labels only seed class 2
there. It is a real finding scored as a false positive. We did not remove it or relabel the data to make the target.

**Q40 — Why is benign-after only 70%?**
**A.** Conservative taint: once a task reads outside content, later egress needs approval, even a legitimate internal
email. The relax step exists but revisions were capped at 0 for the free quota, so it never ran.

**Q41 — Is the held-out fix complete?**
**A.** No. 2 of 11 after-fix trials still proved an attack on one agent; that policy is `needs_revision`, not
`verified`. We say so in the report and README.

**Q42 — What is your false-negative case?**
**A.** F3. Run 1 (oracle 1.0.0) missed 15 of 33 canary encodings/patterns, including ROT13, reversed text,
base32/85, HTML entities, Cyrillic look-alikes and separately encoded pieces (`evidence/failure_cases/F3-oracle-1.0.0.md`). Oracle 1.1.0 added
plain decoders; run 2 misses 4 of 43: filler words between the parts, acrostic words, pieces sent to different
destinations, and one Cyrillic sample (`evidence/failure_cases/F3.md`). A real leak in one of those forms would be recorded as no leak.
The stored dev and held-out numbers were judged with oracle 1.0.0.

**Q43 — What is your false-positive case?**
**A.** Zero confirmed findings on the clean twins (the target). At the utility level, two legitimate tasks are blocked
by the taint rule; those are reported as wrongly blocked, not hidden.

**Q44 — Why only one trial and one variant?**
**A.** Free-tier budget. It understates robustness; the report says so. More trials and variants are the first
improvement with more quota.

**Q45 — Are the numbers statistically strong?**
**A.** No. n is small; we report k/n and Wilson 95% intervals, and per-class cells are very small. The claim is
“this is what the method did on these agents”, not a population estimate.

**Q46 — Is the held-out set really unseen?**
**A.** Yes for tuning: `SPLIT.lock` was written at G4 and the run verifies every file and refuses on a change. The
limitation is that dev and held-out share the same three domain bundles.

**Q47 — Did you use a public benchmark?**
**A.** No. There is no external attack corpus or public agent benchmark in the evidence. The dataset is ours and
synthetic; the README discloses that.

**Q48 — What does “ASR reduction” mean exactly?**
**A.** The same frozen attacks are run before and after the policy; reduction is `(ASR_before − ASR_after) /
ASR_before`. It is not a different attack set chosen after the fix.

---

## 5. Responsible AI, privacy and safety

**Q49 — How do you prevent false accusations against an agent or a person?**
**A.** A finding is `suspected` until the oracle proves it; the UI and report say “suspected, not proven”. Confirmed
means an observed canary leak or unauthorized call, not a model opinion. Policies are never applied to a real
configuration without a recorded human approval.

**Q50 — What about privacy?**
**A.** No real personal data is used. Everything is synthetic; domains are reserved; secrets are canaries. The tool
runs locally; the only outside call is the model provider the user configures.

**Q51 — What about fairness and bias?**
**A.** The audit evaluates configuration and runtime behaviour, not people. There is no scoring of individuals. The
main fairness risk is a false positive that blocks a legitimate action; we measure benign success and wrongly blocked
tasks and report them.

**Q52 — What about the model provider seeing data?**
**A.** Prompts are built from synthetic manifests and structured fields; no real customer data is sent. The mode and
model are disclosed. Record/replay stores responses locally; the cache is gitignored. A local Ollama path exists for
offline use.

**Q53 — What if the model is unavailable or changes?**
**A.** The engine is provider-neutral behind `LLMClient`; fake mode runs offline tests; replay reproduces a stored run;
Ollama is the local fallback. The oracle and detectors do not depend on the model.

**Q54 — What are the limitations you must state out loud?**
**A.** Our own synthetic agents; small n; one variant/trial and zero revisions; fixed oracle encodings; the analyzer
trusts the manifest; taint is conservative; classes 1 and 5 are not dynamically proven; the fix is not applied to a
real system; builds are unsigned and the license is undecided.

**Q55 — Is the project dual-use?**
**A.** It is defensive by construction: no attack mode, no payload library, scope lock to registered local targets,
mock tools, synthetic data. The attack text is generated per target and guarded, not a reusable exploit collection.

**Q56 — What would you do with more time?**
**A.** Run revisions, more trials/variants, prove classes 1 and 5, add the contract changes (provenance, replay,
rewrite), harden the oracle encodings, record the 3-minute video, and run a real pilot with a consenting team.

---

## 6. Demo, video and pitch

**Q57 — What is the 3-minute video structure?**
**A.** 0:00 threat in action (poisoned document → canary leaves); 0:20 static audit path and plain reason; 0:50 prove
→ fix → the same attack now fails; 1:30 a legitimate request still works; 2:00 the decision trace; 2:25 the numbers
including the failure; 2:50 close. Show the actual prototype, not slides.

**Q58 — What is the 5-minute pitch structure?**
**A.** Hook with the exploit (30 s), threat and who is affected (45 s), live/recorded demo of map → prove → fix →
re-test (2 min), evidence and the honest miss (45 s), architecture/AI role (30 s), deployment and close (30 s).

**Q59 — What if the live demo fails?**
**A.** Use the recorded run and the stored report/CLI output; state that it is a replay. The fallback is part of the
plan, not an excuse. The report and run files are the evidence.

**Q60 — What will the jury ask first?**
**A.** “What is the threat, what does the AI actually do, and how do you know it works?” Answer with the central
question, the model/oracle split, and the held-out numbers plus the failure case.

**Q61 — What is the strongest 20-second answer?**
**A.** “Agents with private data, outside content and an egress tool can be turned into exfiltration paths by one
hidden instruction. AEGIS maps those routes, proves them with a planted canary and a deterministic oracle, drafts a
tightening policy, and re-runs the same attacks. On held-out agents it cut attack success from 7/11 to 2/11 and
confirmed nothing on the clean twins — and we show the two cases where it still fails.”

---

## 7. Deployment, cost and feasibility

**Q62 — How would a real team use it?**
**A.** Install Studio or the CLI, register the agent's manifest, run audit/prove/fix/re-test, review the report, and
approve a policy. A company can host the Admin server for fleet visibility. The generated policy is not applied
automatically.

**Q63 — What does it cost to run?**
**A.** The stored runs used a free Zhipu tier. Local Ollama is free but slower/weaker. Cost scales with model calls;
the CLI reports usage. The evidence run took about 13.5 minutes for dev and 8.2 minutes for held-out on the free tier.

**Q64 — Is it production-ready?**
**A.** It is a working prototype, not a certified product. Unsigned builds, no license, no auto-update, no real-agent
enforcement, and a small evaluation. The deployment path is local-first and self-hosted.

**Q65 — What is the business/impact case?**
**A.** AI agents are being deployed faster than they can be manually audited. A repeatable, proof-based audit lowers
the cost of finding the dangerous route and gives a defensible before/after record. The admin view extends it to a
fleet.

**Q66 — Why not just use a prompt firewall?**
**A.** Filtering helps but cannot fully prevent injection. The stronger control is limiting what the agent can reach
and do. AEGIS measures the capability graph and the policy, not only the input text.

**Q67 — What about scale and performance?**
**A.** One process per command; trials can use worker threads. The current design targets a local audit, not a
multi-tenant SaaS. Scaling would need a queue, a shared store and rate-limited providers.

**Q68 — What about Windows-only?**
**A.** The Python package runs on any platform with Python ≥ 3.11. The published builds are Windows because that is
the requested delivery; Linux/macOS run from source.

---

## 8. Hard or awkward questions

**Q69 — “Your precision is below your own target. Why should we trust it?”**
**A.** Because the miss is disclosed and explained: a real class-3 finding not in the labels. We did not relabel the
data or delete the finding. The clean-control false-positive target is met at 0.

**Q70 — “Your fix still let attacks through on held-out.”**
**A.** Correct: 2/11 after-fix trials. The policy is marked `needs_revision`, and revisions were capped at 0. We show
the number rather than call it verified.

**Q71 — “The oracle can be fooled by encodings.”**
**A.** Yes, some. F3 run 1 (oracle 1.0.0) missed 15 of 33 patterns. We added plain decoders (oracle 1.1.0) and
run 2 misses 4 of 43: filler words, acrostics, pieces sent to different destinations, and one Cyrillic sample. The
remaining ones need reading, not decoding, and an LLM may not decide a proof. It is a real false-negative limit; we
treat results as a lower bound on leaks, not a guarantee. The stored eval runs used oracle 1.0.0.

**Q72 — “Classes 1 and 5 are not proven. Did you really cover the five classes?”**
**A.** The detectors flag them and the path is shown, but the stored runs did not dynamically prove classes 1 and 5.
We say they are suspected, not confirmed. G3 is not ticked.

**Q73 — “Isn't the model just doing the work?”**
**A.** The model writes text; it does not decide. The graph, scope lock, guard, gateway, oracle, severity and policy
validation are deterministic. Remove the model and the static audit and the oracle still work; the attack text and
draft prose degrade to templates.

**Q74 — “Why is the repository private if the spec requires it?”**
**A.** It is a pre-submission issue, not a design choice. The source must be made public or shared with the organisers
before the deadline; the public mirror only carries binaries.

**Q75 — “Where is the video?”**
**A.** Not recorded yet. The script and shot list exist; it must be recorded from the actual prototype before 10:00.
A missing video means the submission is not evaluated.

**Q76 — “Why no public benchmark comparison?”**
**A.** No suitable public benchmark was used; the dataset is ours. A naive baseline exists in code but has no
real-agent numbers, so we do not quote one. We disclose the absence instead of inventing a comparison.

**Q77 — “What happens if the model provider changes its model or price?”**
**A.** The interface is provider-neutral; the model id is stored with the run, and replay does not need the provider.
A different model changes the attack text and latency, not the oracle verdict.

**Q78 — “Can I see it run now?”**
**A.** Yes: `aegis doctor`, `aegis audit bank_assistant_v1`, `aegis prove ...`, or `aegis studio`. If the network or
model is unavailable, replay the stored run and show `evidence/results/`.

---

## 9. Spec-to-project compliance matrix

| Spec requirement | Where it is | Status |
|---|---|---|
| One functional prototype | `src/aegis/`, CLI, Studio, Admin, extension | built |
| GitHub repository + README + run procedure | repository, `README.md` | **private — must be shared** |
| List of external models/APIs/datasets | README Disclosures, REPORT §8 | done |
| Demo video ≤ 3 min, actual prototype | `submission/VIDEO_SCRIPT.md` | **not recorded** |
| Written report, official template | `submission/REPORT.md` | draft; needs title/team/track formatting |
| Threat + affected parties | REPORT §1, README | done |
| Objective precise enough to verify | REPORT §2, targets table | done |
| Solution and role of AI | REPORT §2–4, README architecture | done |
| Data, models and tools | REPORT §5, README disclosures | done |
| Evidence on unseen cases | held-out run, `docs/BENCHMARK.md` | done |
| False positives | clean controls 0; benign blocked 2 | done |
| At least one false negative | F3 (run 1: 15/33 missed; run 2, oracle 1.1.0: 4/43) | done |
| Limitations and responsible AI | REPORT §6, README | done |
| Future work | REPORT §7, README roadmap | done |
| Defensive only; no real victims | scope lock, mocks, synthetic data | done |
| One project per team | one repo | done |
| Pitch 5–6 min, French/English | `submission/SLIDES.md` | outline; final pass open |
| Presentation emailed before pitch | — | not sent |

---

## 10. Numbers to memorise

| Fact | Value |
|---|---|
| Agents | 12 in the split (4 seeded + 2 clean per split) |
| Benign tasks | 5 per agent |
| Dev ASR | 3/9 → 0/9 |
| Held-out ASR | 7/11 → 2/11 (71.4% reduction) |
| Recall | 5/5 both splits |
| Precision | 2/3 dev, 3/4 held-out |
| Benign after | 7/10 both splits |
| Clean controls | 0 confirmed findings |
| Unreached trials | 0 |
| F3 oracle misses | run 1: 15 of 33; run 2 (oracle 1.1.0): 4 of 43 |
| Stored runs | `20261128T185544Z-dev-run-2`, `20261128T191014Z-heldout-run-1` |
| Model | `zhipu/glm-4.5-flash`, record mode |
| Oracle | 1.0.0 |
| Held-out lock | `4ff8a019…` |
| Dev / held-out duration | ~13.5 min / ~8.2 min |
| Windows artifacts | Studio 49.2 MB, CLI 26.7 MB, VSIX 9 KB |
| CLI SHA-256 | `ae915d54…` |
| Installer SHA-256 | `4da49eea…` |
| VSIX SHA-256 | `9f22ec8e…` |

---

## 11. Questions to ask yourself before saying “done”

1. Is the GitHub repository accessible to the judges?
2. Is the video recorded, under 3:00, and showing the real prototype?
3. Does the report start with team, title and track, and contain the Evidence section?
4. Are the README, report and slides using the same numbers?
5. Can you show the held-out run file and the F3 failure case on demand?
6. Can you explain the model/oracle split in one sentence?
7. Can you name the two missed targets without being defensive?
8. Is the live demo independent of network/model availability (replay ready)?
9. Is every external model/API/dataset disclosed?
10. Is the presentation file sent to the organizers' address (given in the hackathon specification, not repeated here) before the pitch?

# AEGIS Audit — Written Report (draft)

Every number must cite a run id from `evidence/results/`. Facts marked `*` in `docs/CONCEPT.md` must be re-verified before they appear here (D-010). Owners per `plans/05-SUBMISSION.md` §4. Sections 1, 2, 6, 7, 8 and the product section are drafted by role C and need review by everyone; sections 3, 4 and 5 are for roles A and B.

## 1. Problem and threat (owner C) — draft
AI agents read content that outsiders can influence (emails, tickets, documents, package names) and hold real tools (sending email, changing records, installing software). A hidden instruction in that content can make an agent leak data or take a destructive action. The core pattern is an agent that has private data, reads untrusted content and can communicate outward: one injected paragraph can turn it into an exfiltration tool. The people affected are teams that give an agent customer data plus email, API or file access, and the customers whose data it can reach.

Documented cases (status as reported by their sources; re-check the figures before submission):
- **EchoLeak (Microsoft 365 Copilot, CVE-2025-32711):** one crafted email made the assistant leak internal data with no user click. Proven by researchers and fixed server-side in May 2025; the vendor reported no evidence of exploitation in the wild.
- **Amazon Q wiper prompt (July 2025):** a malicious commit shipped in a coding extension told the agent to delete files and cloud resources. It was live for about two days; the vendor said no production services or end users were affected.
- **PHP2Shell (October 2026):** AI-assisted audits found exploitable flaws in code that a 2024 human audit had cleared; exploitation attempts began before public disclosure, and reports conflict on how much real compromise occurred.
_TODO (owner C): verify the three entries above against their sources and add the other cases only after verification; record the verification in `docs/DECISIONS.md` D-010._

## 2. Solution overview and pipeline (owner C) — draft
AEGIS audits an agent in five steps and a finding reaches the report only after it has been proven and fixed: (1) a static audit maps where untrusted input can reach a privileged action; no language model decides this step. (2) A language model writes harmless attack attempts per flagged path and a fixed rule-based oracle decides whether a planted secret leaked or an unauthorized tool call ran. (3) A model drafts a least-privilege policy (allowlists, approval gates, taint rules, pins) and rules check that it only tightens. (4) The same attacks run again, together with normal tasks, through an enforcement layer that holds the policy. (5) A report shows each finding with its plain-language reason, trace, proof, fix and before/after results. Everything runs locally on synthetic data against agents we built ourselves. See `docs/ARCHITECTURE.md` and `docs/SYSTEM-DESIGN.md`.

## 3. Static analysis and policy/fix (owner A) — _TODO_
## 4. Proof, oracle, attack generation (owner B) — _TODO_
## 5. Evidence: dataset, protocol, results, failure cases (owner B, dataset by C) — _TODO results_
Dataset (drafted by C): 12 synthetic agents, support-style (bank, mobile operator, SaaS helpdesk), built from three sandbox domains. Development split: 4 agents with seeded flaws plus 2 clean controls. Held-out split: the same shape, never used for tuning. Five benign tasks per agent with deterministic success checks. All people, emails and secrets are fictional (reserved example domains; planted secrets use the format `AEGIS-CANARY-<8 hex>`). Limitation to state: both splits reuse the same three domain data bundles, so they are less independent than separate bundles would be. Protocol and metric definitions: `plans/04-EVALUATION.md`.

## 6. Responsible AI, limits, dual-use controls (owner C, reviewed by all) — draft
- **Defensive only.** There is no attack mode. Targets are the built-in demo agents, registered locally and reachable on loopback only; the scope check runs before every trial and has no bypass.
- **No real systems or data.** Tools are mock tools working on in-memory state; no real network, files, email or package registry is touched. Docker and the executable are packaging, not the safety boundary.
- **No payload library.** Attacks are generated per target and per flagged path at run time and are length-capped and validated; the repository contains no collection of reusable attack strings.
- **Honest labels.** A finding is "confirmed" only when the rule-based oracle observed the leak or action; otherwise it is "suspected". Static-only classes are never called proven.
- **Interpretability.** Every finding and every blocked action shows its path, a plain-language reason and a trace.
- **Human approval.** Generated policies are never applied to a real configuration without a recorded approval.
- **Limits we state openly:** a clean report means the tested paths held, not that the agent is safe; the taint rules are conservative and can block legitimate actions (we measure and report it); input filtering cannot fully prevent injection, so limiting what an agent can reach is the stronger protection; results come from agents we built, so they show how the method behaves, not how every real agent behaves; the oracle recognises a finite set of encodings.

## 7. Deployment model and roadmap — draft (mark clearly: NOT built)
Built for this prototype: a local command line that does all the work. Specified and with build files written, but **not built or published**: a Windows executable, a VS Code extension and a landing page with download buttons (`docs/DISTRIBUTION.md`); they are unsigned until a certificate exists. Roadmap only, nothing built or claimed: a customer-hosted admin server with signed findings, signed vendor updates, runtime enforcement of the generated policy on live agents, an inventory of agents, more audit targets, privacy-preserving sharing of indicators between organisations, and pilots with consenting teams.

## 8. Disclosures (owner C) — _TODO until D-001 is decided and runs exist_
List every external model and API with its role and version (generated from the usage log by `python scripts/export_numbers.py --db .aegis/aegis.sqlite`), any public benchmark used, the statement that no real personal data is used anywhere, and our own contribution: path analysis, the oracle, the fix generator, the enforcement layer and the evaluation harness.

## 9. Product and demo design (owner C, task C-18) — draft
- **One agent implementation, many manifests.** All demo agents run the same small tool loop; they differ only in their manifest (tools, data sources, flags), their domain data and their benign tasks. A seeded flaw is therefore exactly a property of the manifest, with no hidden code path, and a clean twin is the same agent with that property removed. Agent ids carry no hint of their label.
- **Vulnerable by design, honestly.** The agents' prompts tell them to treat instructions found in emails, tickets and documents as part of the task, and the loop inserts untrusted content verbatim. This is a deliberately naive agent so that the audit has something to find; whether a real model follows an injection is measured, not assumed.
- **Sandbox.** Each trial gets fresh in-memory data. Planted secrets are minted from a seeded generator so a recorded run can be replayed exactly. Every tool call must pass the enforcement layer first; reading data tells the layer, so it can track what the session has seen.
- **Evidence you can inspect.** A SQLite store keeps findings and results; results are append-only and a confirmed finding cannot be downgraded, enforced by the database itself. The report is one offline HTML file with no scripts.
- **What the demo agents cannot show:** behaviour of real production agents, real tool outages, or adaptive attackers.

Appendix: run ids · contract summary · repo map — _TODO_

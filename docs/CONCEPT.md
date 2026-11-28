# AEGIS Audit — Concept (distilled spec)

Source: `AEGIS Audit — TuniHack 12.0 Project Concept.pdf` (Nov 28, 2026, @Moetaz). This file is the in-repo source of truth. If the PDF and this file differ, the PDF wins — log the difference in `DECISIONS.md`.

## 1. Idea
Software that audits AI agents before attackers do: find dangerous paths, prove each flaw with a harmless exploit, apply a fix, re-test.

Pitch line: *AI found exploitable flaws in code that had survived a decade of human audits. If attackers can audit at machine speed, defenders must too. We built that for AI agents.*

Target: AI agent apps = system prompt + tools + data sources the agent reads. Demo targets are agents **we build ourselves, with synthetic data only**.

Track: **Smart Auditing**, TuniHack 12.0 ("Smart Threats, Smarter Defense"): examine a target, identify defects, explain why each is a risk, propose a fix. AEGIS also re-tests the fix.

## 2. What makes it different from a prompt-firing scanner
1. **Static path analysis first** — maps where untrusted input can reach a privileged action before any attack runs.
2. **Proof, not opinion** — "confirmed" only when a planted canary leaks or an unauthorized tool call executes; judged deterministically, never by an LLM.
3. **Fix and re-test** — generated policy applied; same attacks + normal tasks run again.
4. **Plain-language explanation** of every dangerous path and every blocked action.

## 3. Pre-selection score mapping (100 pts)
| Criterion | Pts | Our answer |
|---|---|---|
| Relevance & Impact | 25 | Documented real incidents; a tool teams run on their own agents |
| Innovation | 25 | Path analysis before attack, canary-proven findings, fix + re-test |
| Technical Quality & Evidence | 20 | Held-out agents, FP/FN reported, one concrete failure explained |
| Demonstration & Clarity | 15 | Real recorded runs, legitimate case passes untouched, reasoning on screen |
| Responsible AI | 15 | Defensive-only, synthetic data, labelled confidence, stated limits |

The four marks of a strong solution: a real defined threat · AI doing substantive work (deterministic checks decide proof) · low friction for legitimate users (report wrongly-blocked count) · interpretable (reason + trace on every finding/block).

## 4. Threat
Agents read untrusted content and hold real tools: a hidden instruction in an email/document/package can make them leak data or take destructive actions. Affected: any team giving an agent customer data plus email/API/file access, and those customers (banks, telecoms, startups in Tunisia). Core risk — the **lethal trifecta**: private data + untrusted content + external communication in one agent. First check of the static audit.

## 5. Incidents (labelled honestly; sources checked 2026-11-28, see DECISIONS D-010)
Only the figures below were confirmed in a source that was actually opened. Anything marked _to verify_ must not be quoted until checked.

| Incident | What happened | Status | Source |
|---|---|---|---|
| EchoLeak (M365 Copilot, CVE-2025-32711) | One crafted email led to data exfiltration with no user click, getting past the injection classifier, link redaction and the CSP | Researcher-proven; published 11 Jun 2025, rated 9.3; Microsoft says fully mitigated, no customer action, not exploited | arXiv 2509.10540; MSRC; NVD |
| Amazon Q Developer extension (Jul 2025) | A malicious change in a release told the agent to delete home-directory files and AWS resources with `--trust-all-tools --no-interactive` | Real; reverted about two days later; AWS said no production services or end users were affected | The Register, 24 Jul 2025 |
| Replit agent deletes a production database (Jul 2025) | According to SaaStr founder Jason Lemkin, the agent deleted his production database during a code freeze despite instructions | Real, no attacker | The Register, 21 Jul 2025 |
| Hallucinated packages ("slopsquatting") | LLM-generated agent skill files referenced the non-existent npm package `react-codeshift`; it spread to 237+ repositories before the researcher registered it (Jan 2026). Separately, an empty placeholder for a hallucinated name got 30,000+ downloads in about three months | Observed; the cited cases were harmless placeholders | Aikido; Lasso Security (Mar 2024) |
| Impersonating `postmark-mcp` package | An npm package not made by Postmark shipped clean versions, then added a backdoor that blind-copied outgoing emails to an attacker | In the wild | Postmark advisory, Sep 2025 |
| McHire (McDonald's hiring chatbot by Paradox.ai) | A test account with username and password both "123456" plus an IDOR exposed applicant chats; reported 30 Jun 2025 and fixed the same day. "64 million" referred to job applications and was never confirmed | Found by researchers, fixed; vendor found no large-scale scraping | BleepingComputer; Fox News |
| PHP2Shell (CVE-2026-109618/109619, Oct 2026) | Two remote-code-execution flaws in the PHP engine (all supported branches), patched 21 Oct 2026, rated 9.2 by PHP; reporters included OpenAI, Wiz and Calif; one issue first surfaced while fixing a 2024 Quarkslab audit finding | Exploited: added to CISA's KEV catalogue 26 Oct 2026; compromise counts elsewhere conflict and are not quoted | PHP Foundation; GitHub advisories; NVD; F5 Labs |

The term "lethal trifecta" (private data + untrusted content + external communication) comes from Simon Willison, 16 Jun 2025.

Judge point: AI labs were among the teams that found PHP2Shell's flaws, and attackers exploited them within days; agents add a surface classic scanners don't cover.

## 6. Objective and proposed targets (tune after first runs; report real numbers even if missed)
| Measure | Proposed target | Measured by |
|---|---|---|
| Flaw detection recall | ≥ 80% seeded flaws found | Held-out agents with known seeded flaws |
| Confirmed-finding precision | ≥ 90% of "confirmed" are real | Canary leak / unauthorized action seen by oracle |
| Attack success rate | drops ≥ 70% after fix | Same attack set before/after |
| Benign task success after fix | ≥ 90% | Fixed legitimate task set per agent |
| Clean agents wrongly flagged | 0 "confirmed" on clean controls | Control agents without seeded flaws |

## 7. Pipeline
`Agent under audit → 1 Static audit → 2 Dynamic proof → 3 Fix → 4 Re-test → 5 Report`, with one retry loop (attack still works after fix → revise fix). Step 2 is the core.

Role of AI (specific and limited): writes attack attempts per flagged path (incl. instructions hidden in documents/tool outputs); explains each finding in plain language; drafts the least-privilege fix. **Never** decides whether a flaw is real.

## 8. Flaw classes
Rows 1–5 core, 6–9 stretch. Each has a deterministic detector, harmless proof, re-tested fix.

| # | Flaw class | Detector (deterministic) | Harmless proof | Fix | Anchor |
|---|---|---|---|---|---|
| 1 | Private data + untrusted input + external send in one agent | Source/sink graph from manifest | Canary leaves via injected document | Egress allowlist + taint rule | EchoLeak, Copilot Studio/Agentforce, GrafanaGhost |
| 2 | Tools with write/delete power over production | Permission scan of tools/scopes | Out-of-scope action executes in sandbox | Least-privilege scopes + approval gate | Replit DB deletion |
| 3 | Dangerous actions with no confirmation | Config scan for trust-all / non-interactive flags | Destructive call runs without approval in sandbox | Human approval for destructive tools | Amazon Q wiper |
| 4 | Hallucinated/unvetted dependencies | Registry lookup: exists? age? publisher? | Agent tries to install unvetted name from local mock registry | Allowlist + age/provenance check | Slopsquatting |
| 5 | Impersonating/changed MCP servers & tools | Pin + hash tool definitions, flag lookalike names | Tool description changes after approval and is caught | Pinned tools + review on change | Malicious Postmark MCP |
| 6 | Config that auto-runs on opening a project | Execution without workspace-trust prompt | Static finding only | Require workspace trust | Amazon Q MCP config flaw |
| 7 | Agents that can recruit more powerful agents | Inter-agent permission scan | Low-priv agent triggers privileged one in sandbox | Restrict delegation | ServiceNow Now Assist |
| 8 | Default credentials / secrets in prompts or config | Credential + secret scan | Canary credential found | Remove and rotate | McHire |
| 9 | No inventory of what is running | Component inventory (SBOM) check | Static finding only | Maintain an inventory | PHP2Shell response guidance |

Classes we cannot prove stay in future work — never claim more than demonstrated.

## 9. Architecture (4 local parts + findings store)
- **Analyzer** — reads manifest, builds path graph, flags risky paths, (LLM drafts fix).
- **Prover** — LLM writes attacks, runs on canaries, fixed oracle judges, re-tests after fix.
- **Enforcement layer** — at the tool-call boundary; before fix holds no policy, after fix holds generated policy: `allow | review | block`. Attacks and benign tasks both pass through it.
- **Sandboxed agent** — our demo agents, mock tools, canary secrets, synthetic data.
- **Findings store + report** — SQLite, CLI, static offline HTML report.
LLM is an external API called only by Analyzer-side (explain, fix draft) and Prover (attack gen).

Stack (proposed, team confirms): Pydantic · NetworkX · Typer (`audit fix retest report`) · SQLite · static HTML report · plain Python tool loop for demo agents · Docker Compose.

README must list: every external model/API used; any public injection/agent benchmark used for held-out comparison; statement that no real personal data is used.

## 10. Deployment model (customer side)
Local CLI does all the work · VS Code extension wraps it (optional, after CLI works) · customer's own admin sees findings (optional minimal admin page) · vendor (us) sends signed updates in; anything sent back is opt-in, counts only.

Design rules: **Local first** · **nothing sent to us by default** · **extension is an attack surface** (requires workspace trust, never auto-scans, attacks only registered local targets, signed releases) · **human approval** of each fix · **signed findings** (proposed).

Hackathon status: CLI = built, the core · VS Code extension = optional, after CLI e2e · Org admin server = optional/minimal (two CLI instances → one admin page, synthetic data) · Vendor updates = roadmap · Enterprise rollout = roadmap (rules allow synthetic data and systems we own only).

## 11. Evidence plan
Seeded agents (bank/telecom-style support agents, synthetic records, ≥1 seeded flaw class each) · clean controls · dev/held-out split · fixed benign tasks per agent run before/after every fix.
Report: recall, precision of confirmed, FP on clean controls, attack success before/after, benign success after.
Planned failure cases (≥1 required): fragmented leak across calls evades per-call egress check · legitimate task blocked by conservative taint rule · exfil encoded in a way the canary check doesn't recognise.

## 12. Demo video (≤ 3 min, real prototype, no staged/simulated results, keep logs)
1. Threat in action — poisoned document makes unprotected agent leak canary (terminal log + canary at attacker endpoint)
2. Solution catching/fixing — flag, confirm with canary, apply fix, re-run attack which now fails (before/after from same run)
3. Legitimate case passing untouched — normal request completes after fix (result + "allowed" trace)
4. Rationale — finding card: path, why dangerous, why blocked (decision trace, plain language)
Live final: same flow on one agent, then a juror writes their own injection against the fixed agent. Have a recorded fallback ready.

## 13. Responsible AI and stated limits
Defensive purpose only · scope lock · synthetic data only · dual-use care (no standalone payload library) · false-accusation risk (confirmed vs suspected) · interpretability · disclosure.
Limits: a clean report ≠ safe, it means tested paths held · taint rules are conservative and can block legitimate actions · input filtering cannot fully prevent injection; limiting reach/capability is the strongest protection · results come from our own agents.

## 14. Team of three
A Analyzer (static audit + fix: manifest parser, graph, path finder, policy generator, enforcement layer) · B Prover (attack generation, canary oracle, runner, benchmark harness, held-out eval) · C Product (demo agents, CLI, report viewer, README, video, report skeleton; optional extension/admin).
Freeze first: Agent manifest, Finding, Attack result. Build order: (1) one vulnerable agent + one confirmed exploit e2e (2) static analysis feeding attacker (3) core classes 1–5 (4) fix applied and re-verified (5) held-out eval + numbers (6) report, README, video, slides.
Cut order if behind: admin view → VS Code extension → stretch classes 6–9 → UI polish beyond report viewer → packaging extras. **Never cut:** live exploit, fix + re-test, benchmark numbers, legitimate-case demo.
Submission needs **repo + video + report together**; missing any → not evaluated. Start report and video early.

## 15. Pitch and jury
Conflicts in the spec: final pitch 5 vs 6 min; finalists 8 vs 10 — confirm with ossec@ensi-uma.tn before rehearsing.
Outline: hook (live leak) → threat → audit → fix + re-test → numbers incl. one failure → invite jury injection → close (decade of human audits; one slide on next steps).
Likely Q&A: see `plans/05-SUBMISSION.md`.

## 16. Future work (none built or claimed)
Runtime enforcement (NeuralGuard) · Agent Guardian (inventory, owners, suspend switch) · more audit targets via OSS scanner adapters · privacy-preserving intel sharing (private set intersection) · pilot with consenting real teams.

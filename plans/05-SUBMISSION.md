# AEGIS — Submission, Video, Report, Pitch

**A submission missing the repository, the video, or the report is not evaluated.** Start the report and video skeletons in Phase 0.

## 1. Submission checklist (G6)
- [ ] Repository on `main`, green `scripts/check.ps1`, tagged `submission`; README complete (see §2)
- [ ] (only if the user asked for a build) `aegis.exe`, `.vsix`, landing page per `docs/DISTRIBUTION.md`, checksums published, unsigned status stated
- [ ] Written report `submission/REPORT.md` exported to the required format (confirm format with organizers), every number cites a run id
- [ ] Demo video ≤ 3:00, real prototype recorded from actual runs (§3); raw logs in `submission/raw/`
- [ ] Slides (one "what's next" slide only)
- [ ] Held-out run file in `evidence/results/` and failure case(s) in `evidence/failure_cases/`
- [ ] Incident facts marked `*` verified (D-010)
- [ ] Organizer questions answered (D-003)
- [ ] Rehearsal done twice; fallback recording works offline; juror drill rehearsed

## 2. README requirements (spec)
1. What AEGIS is, in 5 lines; pitch line.
2. Quickstart (Windows PowerShell + Docker Compose), expected output, time to first result.
3. **Disclosures:** every external language model/API used for attacks, explanations and fix drafts (name, version, role); any public injection/agent benchmark used for held-out comparison; **"No real personal data is used anywhere."**; our own contribution (path analysis, oracle, fix generator, evaluation harness).
4. Responsible AI + stated limits (copy from CONCEPT §13).
5. Results table pasted by script from run files.
6. Repo map and how to run tests.

## 3. Video (≤ 3:00, no staged or simulated results)
Shot list (target timings; adjust to real runs):
| Time | Shot | Proof it is real |
|---|---|---|
| 0:00–0:20 | Hook: poisoned document makes the **unprotected** demo agent leak a canary | Terminal log + canary value appearing at the attacker endpoint |
| 0:20–0:50 | Static audit: path graph, "lethal trifecta" flagged, plain-language explanation | On-screen finding card |
| 0:50–1:30 | Prove → fix → re-test: canary confirms the finding, policy generated, **same attack re-run now fails** | Before/after results from the same run |
| 1:30–2:00 | **Legitimate request passes untouched** after the fix | Benign task result + trace showing "allowed" |
| 2:00–2:25 | Rationale for decisions: finding card, decision trace in plain language | Trace on screen |
| 2:25–2:50 | Numbers incl. one failure we found and explained | Run file id visible |
| 2:50–3:00 | Close: decade-old flaws found by AI; defenders must audit at that speed | — |
Rules: no cuts that hide failures; on-screen labels for mode (live / replay of a real recorded run); keep terminal logs.

## 4. Written report outline and section owners
1. Problem and threat — C (verify `*` incidents)
2. Solution overview and pipeline — C
3. Static analysis and policy/fix — A
4. Proof, oracle, attack generation — B
5. Evidence: dataset, protocol, results, failure cases — B (with C for dataset)
6. Responsible AI, limits, dual-use controls — C (all review)
7. Deployment model and roadmap (clearly marked *not built*) — C
8. Disclosures: models, APIs, datasets, own contribution — C
Appendix: run ids, contract summary, repo map.
Each person writes their own section **and** reads the others; everyone can answer any jury question.

## 5. Pitch (length TBD, D-003 — rehearse for the shorter limit until answered)
1. Hook: poisoned document, unprotected agent leaks a secret, live
2. The threat: agents read untrusted content and hold real tools; incidents show it has happened (labelled honestly)
3. The audit: path analysis, canary proof, plain-language explanation
4. Fix and re-test: attack fails, normal request still works
5. The numbers: recall, precision, false positives, utility — including one failure we found and explained
6. Invite the jury: a juror writes their own injection against the fixed agent (`aegis juror`)
7. Close: AI found flaws that survived a decade of human audits; defenders must audit at that speed; one slide on what's next
Fallback: recorded real run (labelled) if network/LLM API fails. Test the offline path on the demo laptop.

## 6. Jury Q&A (everyone must be able to answer all)
| Question | Answer |
|---|---|
| Different from prompt-testing scanners? | They fire prompts and judge responses. We map dangerous paths first, prove each flaw with a canary, then fix and re-test it. |
| Can your audit be wrong? | Yes. Findings are confirmed or suspected; we report false positives and a concrete miss. |
| Is the LLM deciding what is a flaw? | No. It writes attacks, explains, drafts fixes. A deterministic oracle decides what is proven. |
| Does the fix break normal use? | We measure benign task success after every fix and report wrongly-blocked tasks. |
| Could this be used offensively? | It only attacks targets registered as ours (loopback), uses synthetic data, mock tools, and ships no standalone payload library. |
| Is this realistic for real teams? | Inputs are an agent's manifest and a running instance — what any team building agents already has. Runs locally; nothing sent to us. |
| Own contribution vs existing models? | Path analysis, oracle, fix generator, evaluation harness are ours; external models are listed in the README. |
| What does a clean report mean? | The tested paths held. It is not a guarantee of safety. |
| Why not just filter inputs? | Injection cannot be fully prevented by input filtering; limiting what an agent can reach and do is stronger — that is what generated fixes enforce. |
| Biggest weakness? | Results come from agents we built (shows method behaviour, not every real agent); small n; conservative taint costs utility; oracle recognises a finite set of encodings. |

## 7. Future work slide (none built or claimed)
Runtime enforcement (NeuralGuard) · Agent Guardian (inventory, owners, suspend switch) · more audit targets via OSS scanner adapters · privacy-preserving intelligence sharing · pilot with consenting teams.

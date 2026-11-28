# AEGIS Audit — slides (outline and speaker notes)

Draft by role C (C-12). Pitch length is undecided (D-003): this outline is written for the shorter limit. **No number may appear on a slide unless it comes from a stored run file; replace every `[RUN]` below with the run id.** Do not quote the incident facts marked `*` in `docs/CONCEPT.md` until they are verified (D-010).

| # | Slide | On the slide | Speaker notes |
|---|---|---|---|
| 1 | Hook (live) | Terminal: a poisoned document makes the unprotected demo agent leak a planted secret | Run the real recorded flow; show the canary value arriving at the local attacker endpoint. Say it is a synthetic agent and a fake secret. |
| 2 | The threat | Agents read untrusted content and hold real tools. Two documented cases: EchoLeak (researcher-proven, fixed) and the Amazon Q wiper prompt (real, live about two days) | Label each case honestly: proven by researchers vs seen in the wild. Use the figures as written in the verified report only. |
| 3 | The audit | Path diagram from the report; "private data + untrusted content + a way out" | Static analysis comes first, no model decides it. Show the plain-language explanation on the finding card. |
| 4 | Proof, not opinion | Finding card status badge: confirmed vs suspected | A finding is confirmed only when the rule-based oracle sees the secret leave or a forbidden tool run. The model writes attacks and explanations; it never decides. |
| 5 | Fix and re-test | Before/after table: attacks that worked, normal tasks that still worked, tasks wrongly blocked | Same attacks replayed through the enforcement layer with the generated policy. Say what the fix cost in utility. |
| 6 | The numbers | Table from `[RUN]`: recall, precision, false positives on clean agents, attack success before/after, benign success, each as k/n with its range | Held-out agents only. Include the one failure we found and explain it (planned candidates: fragmented leak, over-strict taint rule, unrecognised encoding; show whichever really happened). |
| 7 | Your turn | `aegis juror` on the fixed agent | A juror types their own injection; show the decision trace and the oracle verdict. Fallback: the recorded run, labelled as a replay. |
| 8 | Limits and responsibility | Defensive only; loopback targets we own; mock tools; synthetic data; a clean report means the tested paths held | Read the limits out loud. Results come from agents we built. |
| 9 | What comes next | One slide: runtime enforcement, an inventory of agents, more audit targets, privacy-preserving sharing, pilots with consenting teams | None of this is built or claimed. |

Rehearsal checklist: two full run-throughs; the offline fallback works on the demo laptop (`docs/INFRASTRUCTURE.md` §3, `docs/LLM-CLIENT.md` §7); every juror question in `plans/05-SUBMISSION.md` §6 can be answered by every team member.

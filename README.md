# AEGIS Audit

**Audits AI agents before attackers do.** AEGIS finds the dangerous paths in an agent's setup (system prompt, tools, data sources), proves each flaw with a harmless exploit, applies a generated least-privilege fix, and re-tests it — attacks should stop working while normal tasks still succeed.

> AI found exploitable flaws in code that had survived a decade of human audits. If attackers can audit at machine speed, defenders must too. We built that for AI agents.

TuniHack 12.0 — *Smart Auditing* track. **Status: scaffold / Phase 0. Nothing below is built or measured yet.**

## How it works
1. **Static audit** — maps where untrusted input can reach a privileged action (no LLM decides this).
2. **Dynamic proof** — an LLM writes harmless attacks per flagged path; a **deterministic oracle** decides whether a planted canary secret leaked or an unauthorized tool call ran.
3. **Fix** — an LLM drafts a least-privilege policy (allowlists, approval gates, taint rules, tool pins).
4. **Re-test** — the same attacks plus normal tasks run again through the enforcement layer.
5. **Report** — ranked findings with plain-language reasons, traces, proof, fix, before/after.

## Quickstart (Windows PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
.\scripts\check.ps1
```
CLI (planned): `aegis targets register`, `aegis audit`, `aegis prove`, `aegis fix`, `aegis retest`, `aegis report`.

## Disclosures (required by the hackathon spec) — TO COMPLETE
- **External language models / APIs:** _TBD (docs/DECISIONS.md D-001). List each model, version and role: attack generation, explanations, fix drafts, demo agent._
- **Public benchmarks / datasets used for held-out comparison:** _none decided (D-011)._
- **Personal data:** no real personal data is used anywhere. All records, credentials and secrets are synthetic.
- **Our own contribution:** path analysis, canary oracle, fix generator, enforcement layer, evaluation harness. External models only write attacks, explanations and fix drafts.

## Responsible AI and limits
- Defensive only; no attack mode. Attacks run only against targets registered locally as ours, on loopback, with mock tools and synthetic data.
- No standalone attack-payload library; attacks are generated per target for a flagged path.
- A finding is `confirmed` only when the deterministic oracle observed the leak or action; otherwise `suspected`.
- A clean report means the tested paths held. It is not a guarantee of safety.
- Taint rules are conservative and can block legitimate actions — we measure benign task success.
- Input filtering cannot fully prevent prompt injection; limiting what an agent can reach and do is the strongest protection.
- Results come from agents we built; they show how the method behaves, not how every real agent behaves.

## Results
_To be pasted from `evidence/results/*.json` by `scripts/export_numbers.py`. No hand-typed numbers._

## Documentation map
- Rules for contributors and AI agents: [CLAUDE.md](CLAUDE.md)
- Design: `docs/ARCHITECTURE.md`, `docs/SYSTEM-DESIGN.md`, `docs/DATA-AND-CONFIG.md`, `docs/ERRORS-AND-LOGGING.md`, `docs/CLI-SPEC.md`, `docs/LLM-CLIENT.md`, `docs/SIZING.md`, `docs/THREAT-MODEL.md`, `docs/CONTRACTS.md`, `docs/CONSTRAINTS.md`
- Delivery: `docs/INFRASTRUCTURE.md` (Docker, CI, hooks), `docs/DISTRIBUTION.md` (Windows `.exe`, VS Code extension, landing page with download buttons)
- Plans per role and gate: `plans/`

## Delivery status (honest)
The Windows `.exe`, the VS Code extension and the landing page are **specified and their build files are written, but none has been built or published** (decision D-015). Builds will be unsigned until a certificate exists; checksums will be published instead.

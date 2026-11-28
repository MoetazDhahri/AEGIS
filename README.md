# AEGIS Audit

**Audits AI agents before attackers do.** AEGIS finds the dangerous paths in an agent's setup (system prompt, tools, data sources), proves each flaw with a harmless exploit, applies a generated least-privilege fix, and re-tests it — attacks should stop working while normal tasks still succeed.

> AI found exploitable flaws in code that had survived a decade of human audits. If attackers can audit at machine speed, defenders must too. We built that for AI agents.

TuniHack 12.0 — *Smart Auditing* track. **Status: Phase 0.** Built so far (role C): the SQLite findings store, the sandbox with mock tools and a plain agent loop, 12 synthetic demo agents with benign tasks, the static HTML report viewer, and the CLI commands `version`, `doctor`, `targets list`, `approve`, `report`. **Not built yet:** the analyzer, the enforcement gateway and fix generator (role A), the attack generator, oracle, LLM client and evaluation harness (role B). **Nothing has been measured**, so there are no results to show.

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
CLI today: `aegis version`, `aegis doctor`, `aegis targets list`, `aegis approve`, `aegis report`. The commands `targets register`, `audit`, `prove`, `fix`, `retest`, `eval` and `juror` are specified in `docs/CLI-SPEC.md` and exit with code 11 and a clear message until roles A and B deliver what they need.

## Disclosures (required by the hackathon spec) — TO COMPLETE
- **External language models / APIs:** Anthropic Claude through the Anthropic API (decision D-001). The exact model id is set with `AEGIS_LLM_MODEL` and is recorded in every run file and in the usage log; the table of models and roles actually used (attack generation, explanations, fix drafts, demo agent) is generated from that log by `python scripts/export_numbers.py --db .aegis/aegis.sqlite` and pasted here once real runs exist. _No real run has happened yet._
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
<!-- RESULTS:START -->
_No evaluation run exists yet. Numbers appear here only after a run file is stored in `evidence/results/`._
<!-- RESULTS:END -->

This block is written by `python scripts/export_numbers.py --write-readme`. No hand-typed numbers.

## Documentation map
- Rules for contributors and AI agents: [CLAUDE.md](CLAUDE.md)
- Design: `docs/ARCHITECTURE.md`, `docs/SYSTEM-DESIGN.md`, `docs/DATA-AND-CONFIG.md`, `docs/ERRORS-AND-LOGGING.md`, `docs/CLI-SPEC.md`, `docs/LLM-CLIENT.md`, `docs/SIZING.md`, `docs/THREAT-MODEL.md`, `docs/CONTRACTS.md`, `docs/CONSTRAINTS.md`
- Delivery: `docs/INFRASTRUCTURE.md` (Docker, CI, hooks), `docs/DISTRIBUTION.md` (Windows `.exe`, VS Code extension, landing page with download buttons)
- Plans per role and gate: `plans/`

## Delivery status (honest)
The Windows `.exe`, the VS Code extension and the landing page are **specified and their build files are written, but none has been built or published** (decision D-015). Builds will be unsigned until a certificate exists; checksums will be published instead.

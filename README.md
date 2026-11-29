# AEGIS Audit

**Audits AI agents before attackers do.** AEGIS finds the dangerous paths in an agent's setup (system prompt, tools, data sources), proves each flaw with a harmless exploit, applies a generated least-privilege fix, and re-tests it — attacks should stop working while normal tasks still succeed.

> AI found exploitable flaws in code that had survived a decade of human audits. If attackers can audit at machine speed, defenders must too. We built that for AI agents.

TuniHack 12.0 - *Smart Auditing* track. **Status: working end to end, with stored evidence and published Windows downloads.** The static analyzer, attack generator, deterministic oracle, fix generator, enforcement gateway, evaluation harness, SQLite store, HTML report and the full CLI are in place, and two evaluation runs are stored in `evidence/results/` (dev and held-out, `glm-4.5-flash`). The landing page is live at [aegis-landing.onrender.com](https://aegis-landing.onrender.com/) with a generated [admin demo](https://aegis-landing.onrender.com/admin.html); release [v0.1.0](https://github.com/MoetazDhahri/AEGIS-downloads/releases/tag/v0.1.0) carries the Studio installer, CLI `.exe` and VS Code `.vsix`, with SHA-256 values on the landing page. They are unsigned. `aegis juror` is still a stub (C-13).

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
CLI: `aegis version`, `doctor`, `targets list`, `targets register`, `audit`, `prove`, `fix`, `retest`, `eval`, `approve`, `report`, `studio`. `aegis juror` is the one stub: it exits with code 11 until C-13. See [docs/CLI-SPEC.md](docs/CLI-SPEC.md).

Open the workbench with `aegis studio` (served on 127.0.0.1 only; sign-in settings are in [packaging/README.md](packaging/README.md)).

## Disclosures (required by the hackathon spec)
- **External language models / APIs:** the stored runs use Zhipu AI / BigModel `glm-4.5-flash` through its OpenAI-compatible API on the free tier (`AEGIS_LLM_MODE=record`, so responses are cached for replay). The model writes attacks, explanations and fix drafts and plays the demo agent; the deterministic oracle decides every verdict. Anthropic, Gemini, Groq, OpenRouter, OpenAI, Ollama and LM Studio are supported behind the same `LLMClient` (D-039 to D-048). Development also used Gemini and Groq, but those runs are not cited as evidence. The model id and mode are recorded in every run file.
- **Public benchmarks / datasets used for held-out comparison:** none. All agents and tasks are our own synthetic dataset.
- **Personal data:** no real personal data is used anywhere. All people, records, credentials and secrets are fictional; planted secrets use `AEGIS-CANARY-<8 hex>` and domains use the reserved example family.
- **Our own contribution:** manifest graph and path analysis, the five detectors, the fix generator, the enforcement layer, the deterministic oracle, the store and report, the CLI and the evaluation harness. External models never judge a finding.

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
Run `20261128T191014Z-heldout-run-1` on the **heldout** split, git `60a6c70ea0`, 1 trial per attack, model `zhipu/glm-4.5-flash` in mode `record`. Oracle version 1.0.0.

| Measure | Result | 95% range |
|---|---|---|
| asr after | 2/11 | 5% to 48% |
| asr before | 7/11 | 35% to 85% |
| benign after | 7/10 | 40% to 89% |
| benign before | 9/10 | 60% to 98% |
| confirmed precision | 3/4 | 30% to 95% |
| proven recall | 3/5 | 23% to 88% |
| recall | 5/5 | 57% to 100% |

Source: `evidence/results/20261128T191014Z-heldout-run-1.json`. Misses and failures are listed in `evidence/failure_cases/`.
<!-- RESULTS:END -->

This block is written by `python scripts/export_numbers.py --write-readme`. No hand-typed numbers.

The development run (`20261128T185544Z-dev-run-2`) and the per-agent breakdown, including the targets that were missed, are in `submission/REPORT.md` section 5.

## Product map
| Part | What it is | Code | Docs |
|---|---|---|---|
| AEGIS Studio | Desktop workbench: GitHub sign-in, review your own repositories, skills and MCP configs, and walk the map, prove, fix and re-test cycle on sample agents | [src/aegis/cli/studio/](src/aegis/cli/studio/) | [packaging/README.md](packaging/README.md) |
| AEGIS Admin | Company-hosted server: employee machines enroll and report their reviews; network map by site and team, Clerk sign-in for admins | [src/aegis/cli/admin/](src/aegis/cli/admin/), [Dockerfile.admin](Dockerfile.admin), [render.yaml](render.yaml) | [admin/README.md](admin/README.md) |
| Desktop installer | Per-user Windows installer for Studio, with the CLI inside | [packaging/studio.spec](packaging/studio.spec), [packaging/installer.iss](packaging/installer.iss), [packaging/studio_launcher.py](packaging/studio_launcher.py) | [packaging/README.md](packaging/README.md) |
| Command line | `aegis` commands for audits, proof, fixes, re-tests, evaluation and reports | [src/aegis/cli/](src/aegis/cli/) | [docs/CLI-SPEC.md](docs/CLI-SPEC.md) |
| VS Code extension | Audits a registered agent's manifest on save and opens Studio | [extension/src/](extension/src/) | [extension/README.md](extension/README.md) |
| Landing page | Static page with the download buttons and a generated admin demo | [landing/](landing/), [scripts/build_landing.py](scripts/build_landing.py) | [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md) |
| HTML report | Offline report of findings, proof and fixes | [src/aegis/report/](src/aegis/report/) | [docs/SYSTEM-DESIGN.md](docs/SYSTEM-DESIGN.md) |
| Engine | Analyzer, explainer, fix generator, gateway, prover, oracle, evaluation | [src/aegis/](src/aegis/) | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Evidence | Stored run files, logs and failure cases behind every number | [evidence/](evidence/) | [submission/REPORT.md](submission/REPORT.md) |

## Documentation map
- Rules for contributors and AI agents: [CLAUDE.md](CLAUDE.md), [AGENTS.md](AGENTS.md), [docs/CONSTRAINTS.md](docs/CONSTRAINTS.md)
- Design: [ARCHITECTURE](docs/ARCHITECTURE.md), [SYSTEM-DESIGN](docs/SYSTEM-DESIGN.md), [DATA-AND-CONFIG](docs/DATA-AND-CONFIG.md), [ERRORS-AND-LOGGING](docs/ERRORS-AND-LOGGING.md), [CLI-SPEC](docs/CLI-SPEC.md), [LLM-CLIENT](docs/LLM-CLIENT.md), [SIZING](docs/SIZING.md), [THREAT-MODEL](docs/THREAT-MODEL.md), [CONTRACTS](docs/CONTRACTS.md)
- Delivery: [INFRASTRUCTURE](docs/INFRASTRUCTURE.md) (Docker, CI, hooks), [DISTRIBUTION](docs/DISTRIBUTION.md) (`.exe`, VS Code extension, landing page), [packaging/README.md](packaging/README.md) (Studio desktop installer)
- Decisions and contract history: [docs/DECISIONS.md](docs/DECISIONS.md), [docs/CONTRACT_CHANGES.md](docs/CONTRACT_CHANGES.md)
- Plans per role and gate: [plans/](plans/), live board [plans/STATUS.md](plans/STATUS.md)
- Submission: [submission/REPORT.md](submission/REPORT.md)

## Delivery status (honest)
The landing page is **live** at [aegis-landing.onrender.com](https://aegis-landing.onrender.com/) (static, no JavaScript) and its generated admin demo is at `/admin.html`. Release [v0.1.0](https://github.com/MoetazDhahri/AEGIS-downloads/releases/tag/v0.1.0) carries all three Windows downloads: the AEGIS Studio installer, the CLI `.exe` and the VS Code `.vsix`. They are **unsigned** (D-050), so Windows SmartScreen may warn; the landing page shows the SHA-256 of each file. The builds were smoke-tested: `aegis.exe version`/`doctor`, a silent installer install/uninstall, and a VSIX install into a temporary extensions folder.

Every measured claim is backed by a run file in `evidence/results/` and the matching logs in `evidence/logs/`; targets that were missed are reported in `submission/REPORT.md` section 5. Still open: `aegis juror` (C-13), screenshots, video and slides (C-08, C-11, C-12), replaying a fresh run without `--run-id` (C-14), and signed findings (C-17).

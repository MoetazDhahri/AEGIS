# Changelog

## 0.1.0 — 2026-11-29

First published evaluation build.

### Added

- Static analyzer with five flaw detectors, route graph and severity table.
- Attack generator, frozen attacks, deterministic oracle and finding confirmation.
- Tighten-only policy generator and enforcement gateway (allow / review / block, taint, pins).
- Re-test and revision loop with benign-task utility measurement.
- SQLite evidence store and offline static HTML report.
- CLI: `audit`, `prove`, `fix`, `retest`, `eval`, `report`, `studio`; `juror` remains a stub.
- AEGIS Studio local workbench and per-user Windows installer.
- VS Code extension: audit on save in a trusted workspace, findings in Problems, open Studio.
- Company-hosted AEGIS Admin with clerk sign-in, enrollment, network map and fleet findings.
- Landing page with a generated admin demo, no JavaScript and no external requests.
- 12 synthetic agents, five benign tasks each, dev/held-out split and `SPLIT.lock`.
- Expanded read tools: `read_email`, `check_package`, `read_calendar`; opt-in `agentic_ops_v1` demo.
- Evidence: dev and held-out runs on `glm-4.5-flash`, benchmark document and failure case F3.

### Published

- `AEGIS-Studio-Setup-0.1.0.exe`
- `aegis.exe` (also published as `aegis-0.1.0-windows-x64.exe`)
- `aegis-audit-0.1.0.vsix`

All unsigned; SHA-256 values on the landing page and in `checksums.txt`.

### Known open items

- `aegis juror` is a stub (needs the juror runner).
- Video and final slide pass.
- Replaying a fresh run without `--run-id`.
- Signed findings, code signing and a license.
- Contract changes for replay tampering, `Decision.REWRITE` and `origin_trust`.
- Classes 1 and 5 are suspected but not dynamically proven in the stored runs; G3 is open.

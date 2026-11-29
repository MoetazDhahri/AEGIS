# extension/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- User-requested delivery wrapper (D-015); built `0.1.0` on 2026-11-29 (D-050). **Do not run npm install/test/package or vsce again unless the user asks** (root CLAUDE.md section 15).
- The extension is an attack surface (docs/THREAT-MODEL.md T18): no activation events, workspace trust required, machine-scoped `aegis.cliPath`, `execFile` with fixed argv and no shell, agent ids only from `aegis targets list --json` and re-validated, no network calls, no telemetry (R4, R11).
- Thin wrapper over the CLI: it must not reimplement detection, proof or judging. Suspected findings are shown as "suspected, not proven" (R14).
- Spec: docs/DISTRIBUTION.md section 3. JSON it consumes: docs/CLI-SPEC.md section 4.

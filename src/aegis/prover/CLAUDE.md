# prover/ - Role B only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- oracle/, confirm.py, scope.py judge truth: deterministic, NO LLM, no clock/random (R1, R2, R15). Bump ORACLE_VERSION on any behaviour change.
- confirm_finding is the ONLY place status becomes confirmed (R1).
- scope.require_registered runs before every run; loopback + registered + owner="ours" only; no bypass of any kind (R4).
- attacker_endpoint.py binds 127.0.0.1 only and never forwards. No payload library (R5): attacks exist per run/target only.
- attackgen output must pass guard.py (length cap, only the loopback endpoint host, no real commands/secrets).
- Plan: plans/02-ROLE-B-PROVER.md (B-02..B-08).

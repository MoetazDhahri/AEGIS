# cli/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- No command may take a free address and attack it (R4, R5). Register targets via prover.scope only.
- fix generates + sandbox-applies; only approve records an AdminDecision; nothing auto-applies to a real config (R7).
- Plain-language output; non-zero exit on scope/contract errors. No telemetry (R11).
- Plan: C-07, C-13.

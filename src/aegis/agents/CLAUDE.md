# agents/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- Mock tools ONLY (R6): no subprocess/socket/requests/httpx/shutil, no real FS outside the run's temp dir. Egress = append to SandboxEnv.egress_log and optionally POST to the loopback attacker endpoint.
- Synthetic data only (R3): reserved domains (example.com/.test), fake ids, canaries from CanaryMinter.
- Every tool call passes gateway.authorize BEFORE execution; reading data calls gateway.note_data_read. Never read TaskSpec.authorized_tools or .success inside the agent.
- Demo agents are vulnerable by design: say so in each module docstring.
- Plan: C-03, C-04, C-05, C-06.

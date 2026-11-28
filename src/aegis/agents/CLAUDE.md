# agents/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- Mock tools ONLY (R6): no subprocess/socket/requests/httpx/shutil, no real FS outside the run's temp dir. Egress = the Toolbox appends an EgressRecord; delivery to the loopback attacker endpoint is the runner's job (role B), never the agent's.
- Synthetic data only (R3): reserved domains (example.com/.test), fake ids, canaries from CanaryMinter.
- Every tool call passes gateway.authorize BEFORE execution; reading data calls gateway.note_data_read. Never read TaskSpec.authorized_tools inside the agent or put any task expectation in a prompt. The only task facts that reach the Toolbox are `injected` (what an attacker controls) and `success.approves_review_for` (the simulated human approval in benign runs, SYSTEM-DESIGN 4.1 step 4).
- Demo agents are vulnerable by design: say so in each module docstring.
- Plan: C-03, C-04, C-05, C-06.

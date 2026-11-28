# enforcement/ - Role A only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- This is the tool-call boundary. PURE and DETERMINISTIC: no LLM, no I/O, no clock, no random (R2, R15).
- authorize() returns a GatewayDecision with a plain-language reason for EVERY call (R13). No policy => allow with reason "no policy loaded (before-fix run)".
- Precedence: block > review > allow. Taint is per-session and sticky.
- Must satisfy ports.ToolGateway. Keep the stub allow-all gateway working until the full engine lands so other roles are never blocked.
- Plan: A-11.

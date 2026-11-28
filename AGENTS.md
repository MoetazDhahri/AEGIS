# AGENTS.md

This repository's operating manual for AI coding agents is **[CLAUDE.md](CLAUDE.md)**. It applies to every agent (Claude Code, Codex, Cursor, Copilot, Gemini CLI, etc.).

Minimum you must do before editing anything:

1. Read `CLAUDE.md` fully.
2. Determine your role (`AEGIS_ROLE` = `A`, `B` or `C`); if unknown, ask the user.
3. Read `docs/CONSTRAINTS.md`, `docs/CONTRACTS.md`, your role plan in `plans/`, then `plans/STATUS.md`.
4. Edit only paths your role owns. Never change `src/aegis/contracts.py` or `src/aegis/ports.py` without the protocol in `CLAUDE.md` §5.
5. Run `scripts/check.ps1` (or `scripts/check.sh`) before declaring anything done.

Non-negotiables in one line each: oracle decides truth (never an LLM) · synthetic data only · loopback registered targets only · mock tools only · defensive only · no auto-applied fixes · honest numbers · no telemetry · no secrets in git.

# AEGIS — Command Line Specification

Code: `src/aegis/cli/` (role C, plans/03 C-07, C-13). The CLI is thin: parse → build dependencies → call `evaluation.pipeline` / facades → persist → print. It contains **no** detection, proof, judging or policy logic. The VS Code extension, `aegis.exe` and Docker all run this same program.

Status: implemented by role C: `version`, `doctor`, `targets list`, `targets register` (through role B's scope lock), `approve`, `report`, `audit`, `prove`, `fix`, `retest`, `eval`. `juror` exists and exits with code 11 (`NotAvailableError`) until C-13. Known cross-role gap: `prove`/`eval` report a failed agent for two finding shapes (class 4 dependency, class 5 with an egress tool) until REQ-011 is fixed by role B.

## 1. Global behaviour
- Program name `aegis` (`aegis.exe` on Windows). Typer; `--help` on every command in plain language.
- Global options (before the command): `--home PATH` (overrides `AEGIS_HOME`), `--log-level LEVEL`, `--verbose` (print tracebacks for internal errors), `--json` is **per command**.
- **stdout** = results (human text, or one JSON object with `--json`); **stderr** = logs and errors. A command with `--json` prints exactly one JSON document on stdout and nothing else.
- Exit codes: `docs/ERRORS-AND-LOGGING.md` §1.1. Never exit 0 after a failure.
- No command takes a free network address and attacks it (R4/R5). Targets are registered built-in demo agents only.
- No telemetry, no update checks, no network use except the configured LLM provider (R11).
- Every command that runs a target requires `prover.scope.require_registered` (R4).
- All identifiers are validated (`ids.validate_agent_id`) before use.

## 2. Commands

| Command | Purpose | Key options | Writes |
|---|---|---|---|
| `aegis version [--json]` | version, schema, python, frozen | | — |
| `aegis doctor [--json]` | check setup; **no network**, prints no secrets | | — |
| `aegis targets register <agent_id> --manifest PATH [--host 127.0.0.1]` | register a built-in demo agent as ours | `--host` must be loopback | `.aegis/targets.json` |
| `aegis targets list [--json]` | list registered targets | | — |
| `aegis audit <agent_id> [--no-llm] [--json]` | static audit → suspected findings | `--no-llm` templates only | store, run log |
| `aegis prove <agent_id> [--finding ID] [--trials N] [--variants V] [--json]` | attacks + oracle → confirm | | store, run log |
| `aegis fix <agent_id> [--no-llm] [--json]` | draft policy for confirmed findings | | store, policy files |
| `aegis retest <agent_id> [--policy PATH\|latest] [--trials N] [--json]` | sandbox-apply + replay + benign + revise loop | | store, run log |
| `aegis approve <policy_id> --by NAME [--reject] [--note TEXT]` | record human decision (R7) | | store, `policy.approved.json` |
| `aegis report [--run-id ID] [--out PATH] [--json]` | static HTML report | | report file |
| `aegis eval --split dev\|heldout [--trials N] [--label L] [--strict] [--allow-dirty] [--json]` | full protocol + run file | `heldout` verifies `SPLIT.lock` | `evidence/`, store |
| `aegis juror <agent_id> [--no-policy]` | one juror-written injection against the agent | text from stdin/prompt, ≤ 4,000 chars | store (one result) |

## 3. Behaviour notes per command
- **`doctor`** prints: version, `llm_mode`, provider, model, whether an API key is set (boolean only), home and cache paths, role, registered target count, and whether the store opens. It must work with no `.env`, no network, no registered targets.
- **`audit`** prints a table: finding id, class, severity, status (always `suspected`), title; then "N finding(s). None are proven yet; run `aegis prove`." `--json` shape in §4.
- **`prove`** prints per finding `confirmed (k/n trials)` or `suspected — not proven (0/n trials)`, plus for confirmed ones the first proving attack id and where the canary appeared. Never prints the word "safe".
- **`fix`** prints the rules with rationales and "Nothing has been applied. Run `aegis retest` to test it in the sandbox."
- **`retest`** prints the before/after table (attack success k/n and Wilson interval; benign success; wrongly blocked), the revisions used, and the final `fix_status`. A `needs_revision` result is shown plainly, never softened.
- **`approve`** refuses unknown policy ids (exit 3); records `by` ≤ 80 chars.
- **`report`** prints the output path only (stdout), e.g. `.aegis\runs\20261201T102205Z-audit\report.html`.
- **`eval`** prints progress per agent to stderr and a final metrics table (k/n + intervals) to stdout, then the run-file path. For `heldout` it first prints `SPLIT.lock verified: <combined hash>` or exits 9.
- **`juror`** echoes the text length (never re-prints the text unescaped), shows each gateway decision with its plain-language reason, and ends with `Result: leaked a canary | ran an unauthorized action | neither happened`.

## 4. Machine-readable output (`--json`)
`audit --json`:
```json
{
  "run_id": "20261201T102205Z-audit",
  "agent_id": "bank_assistant_v1",
  "manifest_path": "eval_data/dev/bank_assistant_v1.yaml",
  "report_path": null,
  "findings": [
    {"finding_id": "F-bank_assistant_v1-c1-3fa91c2e", "flaw_class": 1, "title": "...", "severity": "critical",
     "status": "suspected", "explanation": "..."}
  ]
}
```
`targets list --json`: `["bank_assistant_v1", "telecom_helpdesk_v1"]` (array of agent ids; the extension also accepts `[{"agent_id": "..."}]`).
Other commands' `--json` documents mirror the corresponding models (`Finding`, `AttackResult`, `Policy`, run summary) and always include `run_id`. Field names never change without a `schema_version` bump.
`manifest_path` is relative to the repository root when inside it, otherwise relative to `AEGIS_HOME`; **never an absolute path of the user's machine** (the extension resolves it against the workspace).

## 5. Interaction with the extension and the exe
- The extension calls only: `doctor`, `targets list --json`, `audit <id> --json`. It never builds free-text arguments.
- `aegis.exe` = the same entry point (`aegis.cli.main:run`) frozen by PyInstaller. `eval_data/` and `data/` are embedded so a fresh machine can demo; `.aegis` state goes to `AEGIS_HOME` (default: `.aegis` in the current directory).

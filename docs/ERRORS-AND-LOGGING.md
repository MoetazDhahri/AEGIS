# AEGIS — Error Handling and Logging

Code of record: `src/aegis/errors.py`, `src/aegis/logsetup.py`. Read before writing any `raise`, `except` or log line.

## 1. Error handling

### 1.1 Hierarchy and exit codes
| Exception | Exit | Raised when | Typical handling |
|---|---|---|---|
| `AegisError` | 1 | base; never raise directly | — |
| `ConfigError` | 2 | invalid/missing settings or environment | fix `.env`/flags |
| `ContractError` | 3 | data failed validation at a boundary | fix the data |
| `ManifestError` (⊂ ContractError) | 3 | manifest unreadable/too large/unsafe/invalid | fix the manifest |
| `ScopeError` | 4 | target not registered, not loopback, manifest hash changed | register the target (R4) |
| `ApprovalRequiredError` | 5 | an action needs a recorded approval | run `aegis approve` |
| `LLMError` | 6 | base for model-layer failures | see below |
| `LLMUnavailableError` / `LLMReplayMissError` / `LLMCacheCorruptError` / `LLMOutputInvalidError` | 6 | provider down after retries / replay cache miss / cache file failed integrity / output unparseable after retries | |
| `LLMBudgetExceededError` | 7 | call/token budget used up | raise budget deliberately |
| `StoreError` | 8 | SQLite failure, forbidden write (downgrade, duplicate result id) | investigate; never force |
| `EvaluationIntegrityError` | 9 | split hash mismatch, dirty held-out inputs, ground-truth misuse | stop and ask (R8) |
| `TrialError` | 10 | one trial timed out/crashed (internal; see §1.4) | retried once, then excluded |
| `NotAvailableError` | 11 | a CLI command is specified but the module it needs (another role's work) has not landed yet; the message names the missing task | wait for that role; never fake the result |
| `InternalError` | 70 | a bug | report with the log |
Exit code 0 = success. `aegis audit` returns 0 even when findings exist (findings are results, not failures).

### 1.2 Rules for code
1. Raise the **most specific** class with a plain-language `message` and an actionable `hint`. Never `raise Exception/RuntimeError/ValueError` from AEGIS logic (Pydantic's own `ValueError` inside validators is fine; wrap at the boundary into `ContractError`).
2. **Never swallow.** The only legitimate `except` blocks: (a) retry per §1.3, (b) add context and re-raise (`raise X(...) from exc`), (c) the CLI top level, (d) trial exclusion per §1.4. `except Exception: pass` is forbidden.
3. Messages and hints never contain secrets, API keys, or full prompts. Canary values (synthetic) may appear only in evidence logs, not in error messages.
4. Validation happens **at boundaries** (file read, CLI args, LLM output, DB read). Internal functions may assume validated models.
5. Deterministic packages (`analyzer`, `enforcement`, `prover.oracle`) raise `ContractError`/`InternalError` only; they never retry and never log with timestamps of their own.
6. A failed safety check **fails closed**: scope check error ⇒ no run; missing `definition_hash` for a pinned tool ⇒ block; unparseable policy ⇒ refuse to load.

### 1.3 Retry policy (the only places that retry)
| Operation | Retries | Backoff | Retries on | Then |
|---|---|---|---|---|
| LLM provider call | `AEGIS_LLM_MAX_RETRIES` (3) | 1 s, 2 s, 4 s (+ up to 250 ms jitter; jitter is allowed here because it never affects results) | timeouts, connection errors, HTTP 429/5xx | `LLMUnavailableError` |
| LLM output parse/validate (explain, fix draft, attackgen) | 2 | none (seed +1, +2 so the cache key differs) | invalid format/validation | fall back to the deterministic template; event `*_fallback` |
| Agent reply JSON parse | 1 extra step | none | invalid JSON | `completed=False` after 2 consecutive failures |
| Trial (timeout/crash) | 1 | none | `TrialError` | exclude + count (`trial_errors` in run file) |
| SQLite busy | handled by `busy_timeout=5000` | — | `database is locked` | `StoreError` |
Nothing else retries. In particular **no retry ever re-rolls an attack or an oracle verdict**.

### 1.4 Partial failure semantics
- One trial failing never aborts a run. It is retried once, then recorded in `trial_errors` `{result_id, reason}`; metrics are computed over completed trials and the report prints "N trials excluded".
- One agent failing in `aegis eval` never aborts the split: the agent is recorded `status="failed"` with the error; the run finishes; exit code is that of the *first* failure if `--strict`, else 0 with a warning summary. (Held-out official runs MUST use `--strict`.)
- `LLMBudgetExceededError` and `EvaluationIntegrityError` abort immediately (no partial "official" run file; a run file with `status="aborted"` is still written for audit).

### 1.5 CLI boundary
`aegis.cli.main.run()` catches `AegisError`, prints `Error: <message> (hint: <hint>)` to stderr, exits with `exc.exit_code`. Any other exception prints `Internal error. Please attach .aegis/runs/<run_id>/aegis.log.jsonl` and exits 70 (a traceback goes to the log at ERROR, never to the console unless `--verbose`).

## 2. Logging

### 2.1 Destinations and format
- **Console (stderr):** human format `LEVEL logger: message`, level from `AEGIS_LOG_LEVEL` (default INFO). Results (tables, verdicts) go to **stdout**; logs never go to stdout.
- **File:** `.aegis/runs/<run_id>/aegis.log.jsonl`, one JSON object per line, always at least INFO (DEBUG when `AEGIS_LOG_LEVEL=DEBUG`).
- Every JSON line has: `ts` (UTC ISO-8601 ms), `level`, `logger` (e.g. `aegis.prover.runner`), `run_id`, `event` (snake_case name from §3), `msg`, plus event-specific fields.
- Use `aegis.logsetup.log_event(logger, "event_name", "plain message", agent_id=..., ...)`. Deterministic packages may log, but must not format times or read env.

### 2.2 Redaction (R12)
`RedactingFilter` runs on every handler: replaces configured secret values (the API key) and key-shaped strings (`sk-…`, `AKIA…`, `ghp_…`, `xox…`) with `[REDACTED]`, in the message **and** in extra string fields; truncates messages to 2,000 chars. Never log: prompts or responses in full at INFO (log `prompt_hash`, lengths, token counts), environment dumps, absolute home paths of the user beyond `AEGIS_HOME`, API keys, `Settings.llm_api_key`.
Full prompts/responses exist only in the LLM cache files (`.aegis_cache/`, gitignored) — never in logs.

### 2.3 Levels
`ERROR` = a run or agent failed; `WARNING` = degraded but continuing (fallback used, trial excluded, corroboration mismatch); `INFO` = one line per pipeline step and per finding/trial batch; `DEBUG` = per trial, per gateway decision, per LLM call (no prompt text).

## 3. Event catalog (the only allowed `event` names; add via PR to this file first)
| Event | Level | Fields | Emitted by |
|---|---|---|---|
| `run_started` / `run_finished` | INFO | `kind`, `label`, `status` | cli |
| `manifest_loaded` | INFO | `agent_id`, `sha256` | analyzer.loader |
| `analysis_done` | INFO | `agent_id`, `findings`, `by_class` | cli |
| `explain_fallback` | WARNING | `finding_id`, `reason` | explain |
| `attack_generated` | INFO | `finding_id`, `variants`, `source` (`llm`/`template`) | attackgen |
| `attack_rejected` | WARNING | `finding_id`, `reason` | attackgen.guard |
| `no_carrier_task` | WARNING | `finding_id` | attackgen |
| `trial_started` / `trial_finished` | DEBUG | `result_id`, `phase`, `verdict` | runner |
| `trial_error` | WARNING | `result_id`, `reason`, `attempt` | runner |
| `trial_excluded` | WARNING | `result_id`, `reason` | runner |
| `corroboration_mismatch` | WARNING | `result_id` | runner |
| `benign_canary_leak` | ERROR | `task_id`, `agent_id` | runner (dataset bug) |
| `gateway_decision` | DEBUG | `tool`, `decision`, `rule_id`, `tainted` | enforcement |
| `finding_confirmed` | INFO | `finding_id`, `attack_id`, `encoding` | confirm |
| `fix_drafted` | INFO | `agent_id`, `policy_id`, `rules`, `source` | fixgen |
| `fix_draft_rejected` | WARNING | `agent_id`, `reason` | fixgen.validate |
| `retest_pass` / `retest_fail` | INFO | `agent_id`, `policy_id`, `successes_after`, `benign_rate` | pipeline |
| `policy_approved` / `policy_rejected` | INFO | `policy_id`, `by` | cli |
| `llm_call` | DEBUG | `role`, `model`, `cached`, `tokens_in`, `tokens_out`, `latency_ms`, `prompt_hash` | llm |
| `llm_retry` | WARNING | `role`, `attempt`, `reason` | llm |
| `llm_replay_miss` | ERROR | `role`, `prompt_hash` | llm |
| `llm_budget_exceeded` | ERROR | `calls`, `tokens` | llm |
| `findings_truncated` / `trace_truncated` | WARNING | counts | analyzer/runner |
| `scope_refused` | ERROR | `agent_id`, `reason` | prover.scope |
| `split_verified` | INFO | `split`, `combined` | evaluation |
| `integrity_violation` | ERROR | `reason` | evaluation |
| `report_written` | INFO | `path` | report |
| `target_registered` | INFO | `agent_id`, `host` | cli (via prover.scope) |

## 4. What to log vs not
Log decisions and counts, not content. Evidence content (attacks, traces, results) lives in the store and `evidence/`, not in logs. Anything needed to explain a number must be reachable from the run id: log file → results → run file.

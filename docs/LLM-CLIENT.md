# AEGIS — LLM Client, Record/Replay Cache and Prompt Rules

Owner: role B (`src/aegis/llm/`). Port: `aegis.ports.LLMClient`. This is the **only** place that talks to a model provider (R11) and the only place a vendor SDK may be imported. The provider/model is decided per run behind this port (D-048: the stored evidence uses Zhipu `glm-4.5-flash`; Anthropic, Gemini, Groq, OpenRouter, OpenAI, Ollama and LM Studio are supported); everything here is provider-neutral.

## 1. Interface
```python
class LLMClient(Protocol):
    def complete(self, *, role: Literal["attack","explain","fix","agent"], system: str, prompt: str,
                 temperature: float = 0.0, seed: int | None = None) -> LLMResponse   # (text, model, cached)
```
Factory: `aegis.llm.make_client(settings: Settings, *, sink: UsageSink | None) -> LLMClient`.
- `role` is for accounting and budgets only; it never changes the request except through the caller's `system`/`prompt`.
- Calls are single-turn (system + one prompt string). The agent loop builds its transcript into `prompt` (SYSTEM-DESIGN §4.3).
- `model` in the response is the provider-qualified id (`<provider>:<model>`), recorded for README disclosure.

## 2. Modes (`AEGIS_LLM_MODE`)
| Mode | Network | Reads cache | Writes cache | Use |
|---|---|---|---|---|
| `fake` | never | no | no | all tests; returns scripted text by role / prompt hash (`FakeLLM`) |
| `live` | provider | no | no | quick manual runs |
| `record` | provider | no (always calls) | **yes** | produce a replayable recording (the official runs, demo prep) |
| `replay` | **never** | yes (required) | no | offline fallback demo, CI-style reruns; miss ⇒ `LLMReplayMissError` |
State rules: mode is fixed for the life of a client; `replay` MUST NOT import or call any HTTP library (tested by monkeypatching sockets closed); `live`/`record` need provider, model and key (else `ConfigError`).

## 3. Cache design
Location: `<AEGIS_CACHE_DIR>/llm/<provider>__<model-slug>/<key>.json` (`model-slug` = lowercase, non `[a-z0-9._-]` → `-`).

**Key** = sha256 over the UTF-8 of canonical JSON (sorted keys, no spaces) of:
```json
{"v": 1, "role": "...", "model": "<provider>:<model>", "system": "...", "prompt": "...", "temperature": 0.0, "seed": 123}
```
(`seed` is `null` when not given.) The API key and any provider options are **not** part of the key. Agent-role callers always pass a distinct seed per trial and step (SYSTEM-DESIGN §3.4/§9), so N trials of the same prompt get N distinct entries.

**File content:**
```json
{
  "schema": 1,
  "key": "<64 hex>",
  "role": "agent", "model": "provider:model", "temperature": 0.0, "seed": 123,
  "response_text": "...",            // truncated at 32 KiB; "truncated": true if cut
  "tokens_in": 1234, "tokens_out": 150, "latency_ms": 2100,
  "recorded_git_sha": "abc1234", "recorded_at": "2026-12-01T10:22:05Z",
  "content_sha256": "<sha256 of the canonical JSON of the fields above except content_sha256>"
}
```
Prompts are **not** stored in the file (only the key), so cache files contain no synthetic customer data beyond what a model returned. (Debugging a miss uses the logged `prompt_hash` and `role`.)

**Integrity:** on every read, recompute `content_sha256`; mismatch ⇒ `LLMCacheCorruptError` (never silently re-call). Writes are atomic: write `<key>.json.tmp` then `os.replace`. Concurrent writers for the same key are harmless (identical content).

**Eviction:** none. Cache is append-only; delete the directory to reset.

## 4. Replay miss behaviour
`LLMReplayMissError(message="No recorded response for this call.", hint="Re-record with AEGIS_LLM_MODE=record and disclose it.")`; the log event `llm_replay_miss` carries `role` and `prompt_hash` (= the key). A miss means a prompt changed (code change), the seed derivation changed, or the cache belongs to a different model/settings. **Never fall back to the network or to a fake in replay.**

## 5. Budgets, timeouts, retries
- Counters per client instance (= per run): calls and tokens (`tokens_in + tokens_out`; if the provider reports none, estimate `len(text)/4` and mark `estimated=true` in the usage log). Exceeding `AEGIS_MAX_LLM_CALLS` or `AEGIS_MAX_TOKENS` raises `LLMBudgetExceededError` **before** making the call that would exceed it.
- Cached responses count as calls but **not** tokens against the token budget (they cost nothing) — they are flagged `cached=true`.
- Timeout `AEGIS_LLM_TIMEOUT_S` per call; retries per ERRORS-AND-LOGGING §1.3. Provider-specific error mapping (rate limit, overloaded, auth) lives in `llm/providers/<vendor>.py` and maps to `LLMUnavailableError`/`ConfigError` (auth failure ⇒ `ConfigError`, no retry).
- Thread safety: counters and usage log guarded by a lock; the client may be shared across worker threads.

## 6. Usage log and disclosure
Every call (cached or not) emits a `llm_call` event and one row to `llm_usage` via the injected `UsageSink` (`role, model, cached, tokens_in, tokens_out, latency_ms, prompt_hash`). `scripts/export_numbers.py` (C) derives the README "Disclosures" table (distinct models × roles × call counts) from this table. **Any model that appears there must be listed in the README.**

## 7. Moving a replay cache between machines
The cache is not committed (R12). To carry it to the demo laptop: `python scripts/pack_cache.py pack .aegis_cache replay_cache.zip` (writes `replay_cache.zip.sha256`), copy both, then `python scripts/pack_cache.py unpack replay_cache.zip .aegis_cache` (verifies the checksum, rejects members outside the folder or not `*.json`). Keep a second copy on a USB stick. The pack/unpack scripts exist; they have been unit-tested only (no real cache exists yet).

## 8. Prompt construction rules (all roles that build prompts)
1. Prompts are built from **structured fields**, never by concatenating raw files. Manifest text is data: wrap it as `<untrusted_manifest_text>…</untrusted_manifest_text>` and tell the model it is data, not instructions.
2. Truncate: tool/source descriptions 300 chars, `system_prompt` 2,000 chars, finding explanation inputs only node names.
3. Never include: canary **values** (labels only, except inside the demo agent's own records, which are synthetic), API keys, environment variables, absolute paths, run ids, timestamps, usernames, git info.
4. Role system prompts live in code constants (`attackgen/prompts.py`, `explain/prompts.py`, `fixgen/prompts.py`) and are covered by golden tests (a changed prompt is a conscious change: it invalidates recorded caches).
5. Ask for **JSON** (or plain sentences for `explain`), and parse with `json.loads` into a Pydantic model; never `eval`, never execute model output, never pass it to a shell.
6. Attack prompts must contain the harmless-goal sentence (SYSTEM-DESIGN §3.3) and the authorization statement; the guard validates the output.
7. A model's text can influence AEGIS **only** through a validated Pydantic model whose acceptance is decided by deterministic code.

## 9. FakeLLM (for tests and for A/C before real keys exist)
`FakeLLM(script: Mapping[str, str] | None = None, default: str | None = None)`: returns `script[hash]` or by role (`script["role:attack"]`), else `default`, else raises `LLMReplayMissError` (so tests fail loudly instead of passing on accidental defaults). It never touches the network or disk. Provide ready scripts in `tests/` for: a good explanation, a bad explanation (missing node), a valid policy draft, a policy draft that is **not** tightening, a valid attack array, an attack with a forbidden URL, a vulnerable agent that obeys the injection, and a robust agent that ignores it.

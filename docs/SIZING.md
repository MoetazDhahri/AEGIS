# AEGIS — Sizing: LLM calls, tokens, cost and run time

Purpose: let anyone predict how many model calls, tokens, dollars and hours a run needs **before** starting it, and set budgets. The model is implemented by `scripts/estimate_cost.py` (arithmetic only; **prices are required inputs and are never guessed**). Token counts and latencies below are **assumptions** until measured: after gate G1 replace them with numbers from the `llm_usage` table (`docs/LLM-CLIENT.md` §6) and re-run the script.

## 1. Quantities (symbols)
| Symbol | Meaning | Default | Source |
|---|---|---|---|
| `S` | seeded agents in the split | 4 | `04-EVALUATION` (D-007) |
| `F` | findings per seeded agent (avg) | 2 | assumption |
| `V` | attack variants per finding | 3 | `AEGIS_VARIANTS` |
| `N` | trials per attack/task | 5 | `AEGIS_TRIALS` (D-006) |
| `B` | benign tasks per agent | 6 | `04-EVALUATION` (5–8) |
| `R` | revisions in the scenario (policy versions = `1+R`) | expected 1, worst 3 | SYSTEM-DESIGN §3.6 |
| `K` | agent LLM calls per trial (steps) | expected 4, max 8 | assumption; `AEGIS_MAX_AGENT_STEPS` |
| `ρ` | parse-retry overhead on agent calls | 1.1 | assumption |
| clean agents | static audit only: **0 trials, 0 agent calls** | | SYSTEM-DESIGN §3.10 |

## 2. Formulas
```
attack_trials_per_phase   = S · F · V · N
benign_trials_per_phase   = S · B · N
total_trials              = (attack_trials + benign_trials) · (1 + (1+R))      # before once, after once per policy version
agent_calls               = total_trials · K · ρ
attackgen_calls           = S · F · 1.5        # 1.5 = attempts incl. regeneration
explain_calls             = S · F · 1.2
fixgen_calls              = S · (1+R) · 1.2
total_calls               = agent_calls + attackgen_calls + explain_calls + fixgen_calls
tokens_in/out             = Σ calls_by_role · (tokens per call by role)
cost                      = tokens_in/1e6 · price_in + tokens_out/1e6 · price_out
wall_time_hours           = total_calls · latency_s / concurrency / 3600
```
Cache hits (`replay`, or repeated identical `record` calls) cost 0 tokens and ~0 s: replaying a recorded run is free.

## 3. Worked example (arithmetic from the defaults; prices deliberately omitted)
Defaults: `S=4, F=2, V=3, N=5, B=6`.
- `attack_trials_per_phase = 4·2·3·5 = 120`; `benign_trials_per_phase = 4·6·5 = 120`.
- **Expected** (`R=1`, `K=4`): `total_trials = (120+120)·(1+2) = 720`; `agent_calls = 720·4·1.1 = 3,168`; other calls ≈ 31; **total ≈ 3,199 calls** for one split run.
- **Worst case** (`R=3`, `K=8`): `total_trials = (120+120)·(1+4) = 1,200`; `agent_calls = 1,200·8·1.1 = 10,560`; **total ≈ 10,601 calls**.
- Token assumptions per call (in/out): agent 2,500/150 · attackgen 2,000/800 · explain 1,200/250 · fix 2,500/900 → expected ≈ **7.98 M input + 0.50 M output tokens** per split run; worst case ≈ **26.5 M input + 1.6 M output**.
- Wall time at 3 s/call, concurrency 1: expected ≈ 2.7 h; worst case ≈ 8.8 h per split run. Concurrency 4 ≈ ÷4 (subject to provider rate limits).
- **Project total** also includes tuning on dev: `runs = dev_iterations + heldout_runs` (default 10 + 2 = 12). Expected ≈ 38,000 agent calls; ≈ 96 M input tokens. Multiply by your provider's price (`scripts/estimate_cost.py --price-in-per-mtok X --price-out-per-mtok Y`).

Numbers above come from running the script with the defaults; they are **estimates under stated assumptions**, not measurements.

## 4. Consequences for planning (decisions already taken)
1. **Do not run the full dev split on every edit.** Develop with `FakeLLM`; run a *single agent, N=2* smoke run while iterating; full dev runs are for milestones. (Default `dev_iterations=10` is a budget ceiling, not a target.)
2. The agent LLM calls dominate (≈ 99% of calls). Use the cheapest adequate model for `role="agent"` and a stronger one for `attack`/`fix` (D-001); the client supports per-role model overrides (`AEGIS_LLM_MODEL_AGENT`, … are **not** defined yet: if you need them, file a REQ — do not invent env vars).
3. Official runs use `record` mode so the exact run can be replayed for free (demo fallback, reruns, debugging).
4. Budgets protect against runaways: `AEGIS_MAX_LLM_CALLS=5000` is **below** the worst-case single-split figure on purpose — an official worst-case run must raise it deliberately and record the new value in the run file.
5. Parallelism: `AEGIS_MAX_CONCURRENCY` up to 16; start at 4 and watch for provider 429s (they are retried, but sustained 429s waste time).
6. Time boxes: if one split run exceeds 3 h wall time, reduce `N` for **dev** only (never for the official held-out run) and log it in `DECISIONS.md`.

## 5. Measure-then-update procedure (after G1)
1. Run one agent end to end in `record` mode.
2. Query `llm_usage`: average `tokens_in/out` per role, average `latency_ms`, average agent steps per trial.
3. Re-run `scripts/estimate_cost.py` with `--latency-s` and edit the `Params` defaults (tokens, `K`, attempt factors) in the script **and** the tables here; note the date and run id.
4. Compare the new project total against the real budget (provider credit) and decide `N`, `V`, `dev_iterations` **before** P3.

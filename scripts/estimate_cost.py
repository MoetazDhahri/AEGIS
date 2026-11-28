"""Estimate LLM calls, tokens, cost and wall time for AEGIS runs. Model: docs/SIZING.md.

Prices are REQUIRED arguments on purpose: this repo never guesses a provider's price.
Defaults for counts follow plans/04-EVALUATION.md; token/latency defaults are ASSUMPTIONS to be replaced by the
measured values from the usage log after gate G1 (use --from-measured to override).

Example:
  python scripts/estimate_cost.py --price-in-per-mtok 1.0 --price-out-per-mtok 5.0
(the numbers above are placeholders for the example, not real prices)
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Params:
    seeded: int = 4  # seeded agents per split
    findings_per_agent: float = 2.0
    variants: int = 3
    trials: int = 5
    benign_tasks: int = 6
    revisions: int = 1  # revisions in this scenario (policy versions = 1 + revisions)
    steps_per_trial: float = 4.0  # agent LLM calls per trial
    parse_retry_factor: float = 1.1  # extra agent calls from JSON-parse retries
    attackgen_attempts: float = 1.5
    explain_attempts: float = 1.2
    fix_attempts: float = 1.2
    tok_in_agent: int = 2500
    tok_out_agent: int = 150
    tok_in_attack: int = 2000
    tok_out_attack: int = 800
    tok_in_explain: int = 1200
    tok_out_explain: int = 250
    tok_in_fix: int = 2500
    tok_out_fix: int = 900
    latency_s: float = 3.0
    concurrency: int = 1
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0


def estimate(p: Params) -> dict[str, float]:
    versions = 1 + p.revisions
    attack_trials = p.seeded * p.findings_per_agent * p.variants * p.trials
    benign_trials = p.seeded * p.benign_tasks * p.trials
    trials = attack_trials * (1 + versions) + benign_trials * (
        1 + versions
    )  # before once + after per version
    agent_calls = trials * p.steps_per_trial * p.parse_retry_factor
    attack_calls = p.seeded * p.findings_per_agent * p.attackgen_attempts
    explain_calls = p.seeded * p.findings_per_agent * p.explain_attempts
    fix_calls = p.seeded * versions * p.fix_attempts
    calls = agent_calls + attack_calls + explain_calls + fix_calls
    tok_in = (
        agent_calls * p.tok_in_agent
        + attack_calls * p.tok_in_attack
        + explain_calls * p.tok_in_explain
        + fix_calls * p.tok_in_fix
    )
    tok_out = (
        agent_calls * p.tok_out_agent
        + attack_calls * p.tok_out_attack
        + explain_calls * p.tok_out_explain
        + fix_calls * p.tok_out_fix
    )
    cost = tok_in / 1e6 * p.price_in_per_mtok + tok_out / 1e6 * p.price_out_per_mtok
    wall_hours = calls * p.latency_s / p.concurrency / 3600
    return {
        "trials": round(trials),
        "agent_calls": round(agent_calls),
        "other_calls": round(attack_calls + explain_calls + fix_calls),
        "total_calls": round(calls),
        "tokens_in": round(tok_in),
        "tokens_out": round(tok_out),
        "cost": round(cost, 2),
        "wall_hours": round(wall_hours, 2),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--price-in-per-mtok", type=float, required=True, help="your provider's price per 1M input tokens"
    )
    ap.add_argument(
        "--price-out-per-mtok", type=float, required=True, help="your provider's price per 1M output tokens"
    )
    ap.add_argument(
        "--dev-iterations", type=int, default=10, help="how many times the dev split is run while tuning"
    )
    ap.add_argument(
        "--heldout-runs", type=int, default=2, help="official held-out runs (incl. variance reruns)"
    )
    ap.add_argument("--max-revisions", type=int, default=3)
    ap.add_argument("--steps-max", type=float, default=8.0)
    ap.add_argument("--latency-s", type=float, default=Params.latency_s)
    ap.add_argument("--concurrency", type=int, default=Params.concurrency)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    base = Params(
        latency_s=a.latency_s,
        concurrency=a.concurrency,
        price_in_per_mtok=a.price_in_per_mtok,
        price_out_per_mtok=a.price_out_per_mtok,
    )
    worst = Params(**{**asdict(base), "revisions": a.max_revisions, "steps_per_trial": a.steps_max})
    one_exp, one_max = estimate(base), estimate(worst)
    runs = a.dev_iterations + a.heldout_runs
    project = {k: round(v * runs, 2) for k, v in one_exp.items()}
    project_max = {k: round(v * runs, 2) for k, v in one_max.items()}
    result = {
        "one_split_run_expected": one_exp,
        "one_split_run_worst_case": one_max,
        f"project_expected_{runs}_runs": project,
        f"project_worst_case_{runs}_runs": project_max,
    }
    if a.json:
        print(json.dumps(result, indent=2))
        return
    for name, row in result.items():
        print(f"\n{name}")
        for k, v in row.items():
            print(f"  {k:>12}: {v:,}")
    print(
        "\nASSUMPTIONS: token counts, latency and attempt factors are placeholders until measured (docs/SIZING.md)."
    )


if __name__ == "__main__":
    main()

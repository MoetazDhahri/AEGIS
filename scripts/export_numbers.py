"""Paste measured results into the README from stored run files. No hand-typed numbers (R8).

  python scripts/export_numbers.py                          # print the newest run file as Markdown
  python scripts/export_numbers.py --run-file evidence/results/<run_id>.json
  python scripts/export_numbers.py --write-readme           # replace the block between the RESULTS markers
  python scripts/export_numbers.py --db .aegis/aegis.sqlite # also print the models used (for README Disclosures)

Run files: plans/04-EVALUATION.md section 7. Every row cites the run id and git SHA so a reader can find the evidence.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START, END = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"
NONE_YET = "_No evaluation run exists yet. Numbers appear here only after a run file is stored in `evidence/results/`._"


def newest_run_file(results_dir: Path) -> Path | None:
    files = sorted(results_dir.glob("*.json")) if results_dir.is_dir() else []
    return files[-1] if files else None


def pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def results_markdown(run_file: Path) -> str:
    data = json.loads(run_file.read_text(encoding="utf-8"))
    metrics = data.get("metrics", {})
    llm = data.get("llm", {}) if isinstance(data.get("llm"), dict) else {}
    n_trials = data.get("trials_per_attack", "?")
    trial_word = "trial" if n_trials == 1 else "trials"
    lines = [
        f"Run `{data.get('run_id', run_file.stem)}` on the **{data.get('split', '?')}** split, "
        f"git `{str(data.get('git_sha', '?'))[:10]}`, {n_trials} {trial_word} per attack, "
        f"model `{llm.get('provider', '?')}/{llm.get('model', '?')}` in mode `{llm.get('mode', '?')}`. "
        f"Oracle version {data.get('oracle_version', '?')}.",
        "",
        "| Measure | Result | 95% range |",
        "|---|---|---|",
    ]
    for name, val in sorted(metrics.items()):
        if isinstance(val, dict) and {"k", "n"} <= set(val):
            w = val.get("wilson95")
            rng = f"{pct(w[0])} to {pct(w[1])}" if isinstance(w, list) and len(w) == 2 else ""
            lines.append(f"| {name.replace('_', ' ')} | {val['k']}/{val['n']} | {rng} |")
    try:
        source = run_file.resolve().relative_to(ROOT)
    except ValueError:
        source = run_file
    lines += [
        "",
        f"Source: `{source.as_posix()}`. Misses and failures are listed in `evidence/failure_cases/`.",
    ]
    return "\n".join(lines)


def models_markdown(db_path: Path) -> str:
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT model, role, COUNT(*), SUM(cached) FROM llm_usage GROUP BY model, role ORDER BY model, role"
        ).fetchall()
    finally:
        conn.close()
    out = ["| Model | Role | Calls | Replayed from cache |", "|---|---|---|---|"]
    out += [f"| {m} | {r} | {n} | {c or 0} |" for m, r, n, c in rows]
    return "\n".join(out) if rows else "_No model calls are recorded yet._"


def write_readme(readme: Path, block: str) -> None:
    text = readme.read_text(encoding="utf-8")
    if START not in text or END not in text:
        raise SystemExit(f"{readme.name} has no {START} ... {END} block.")
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    readme.write_text(f"{head}{START}\n{block}\n{END}{tail}", encoding="utf-8", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-file", type=Path)
    ap.add_argument("--results-dir", type=Path, default=ROOT / "evidence" / "results")
    ap.add_argument("--readme", type=Path, default=ROOT / "README.md")
    ap.add_argument("--write-readme", action="store_true")
    ap.add_argument("--db", type=Path)
    a = ap.parse_args()
    run_file = a.run_file or newest_run_file(a.results_dir)
    block = results_markdown(run_file) if run_file else NONE_YET
    if a.write_readme:
        write_readme(a.readme, block)
        print(f"README results block updated ({run_file.name if run_file else 'no run file'}).")
    else:
        print(block)
    if a.db:
        print("\n" + models_markdown(a.db))
    return 0


if __name__ == "__main__":
    sys.exit(main())

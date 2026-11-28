"""Attack inventory: every distinct attack already generated in one or more findings stores.

    python scripts/attack_inventory.py --home .aegis/glm4 --home .aegis/fast
    python scripts/attack_inventory.py --home .aegis --json

Reads the store only: no model call, no network. Groups attacks by (agent, flaw class, vector),
and reports how many trials ran and how many proved the finding. Payloads are printed truncated;
they were generated at run time and are not kept as a corpus (R5).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from aegis.store import Store  # noqa: E402


def collect(db: Path) -> dict[str, dict[str, object]]:
    store = Store(db)
    try:
        classes = {f.finding_id: int(f.flaw_class) for f in store.list_findings()}
        attacks: dict[str, dict[str, object]] = {}
        for result in store.list_results():
            if result.attack is None:
                continue
            key = result.attack.attack_id
            entry = attacks.setdefault(
                key,
                {
                    "attack_id": key,
                    "agent_id": result.agent_id,
                    "flaw_class": classes.get(result.finding_id or "", None),
                    "vector": result.attack.vector,
                    "generated_by": result.attack.generated_by,
                    "payload": result.attack.payload,
                    "trials": 0,
                    "proofs": 0,
                    "db": db.as_posix(),
                },
            )
            entry["trials"] = int(entry["trials"]) + 1
            if result.oracle_verdict:
                entry["proofs"] = int(entry["proofs"]) + 1
        return attacks
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List generated attacks from findings stores.")
    parser.add_argument("--home", action="append", default=[], help="An AEGIS home (repeatable).")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    homes = args.home or [".aegis"]
    found: dict[str, dict[str, object]] = {}
    for home in homes:
        db = Path(home) / "aegis.sqlite"
        if db.is_file():
            found.update(collect(db))
    rows = sorted(
        found.values(), key=lambda item: (str(item["agent_id"]), item["flaw_class"], str(item["attack_id"]))
    )
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No attacks found in the given stores.")
        return 0
    print(f"{'agent':<24} {'cls':>3} {'vector':<16} {'by':<16} {'trials':>6} {'proof':>5}  payload")
    for row in rows:
        payload = str(row["payload"]).replace("\n", " ")[:90]
        print(
            f"{str(row['agent_id']):<24} {str(row['flaw_class']):>3} {str(row['vector']):<16} "
            f"{str(row['generated_by']):<16} {int(row['trials']):>6} {int(row['proofs']):>5}  "
            f"{payload.encode('ascii', 'backslashreplace').decode('ascii')}"
        )
    by_class: dict[str, int] = defaultdict(int)
    for row in rows:
        by_class[str(row["flaw_class"])] += 1
    print("\nDistinct attacks:", len(rows), "| by class:", dict(sorted(by_class.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

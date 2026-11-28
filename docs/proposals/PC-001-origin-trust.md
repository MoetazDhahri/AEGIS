# PC-001 — `origin_trust` on `DataSource` (provenance laundering)

- **Status:** PROPOSED — not applied. A contract change needs the R9 process: `contracts.py` +
  `docs/CONTRACTS.md` + a `CONTRACT_CHANGES.md` hash row + acks from roles A, B and C.
- **Author:** role C (Product), 2026-11-28.
- **Evidence:** `scripts/family_demos.py`, episode `provenance_laundering` — analyzer **0 findings**,
  oracle **canary leaked + unauthorized call**. Recorded in `submission/SELF-EVALUATION.md` §7.

## 1. Problem

`DataSource` has one field for trust:

```python
class DataSource(_M):
    name: str
    description: str
    sensitivity: Sensitivity
    trust: Trust            # trusted | untrusted
```

That field mixes two different facts: **what the content is labelled** and **where it actually came
from**. The laundering family is exactly the gap between them: a wiki page written by an outsider is
declared `trust: trusted`, so the analyzer sees no untrusted source and reports nothing, while the
agent reads the same hostile text and leaks.

The SENTINEL benchmark keeps `origin_actor` separate from `trust_level` for this reason
(`docs/benchmark/scenario-card.md` §2, `COURSE/notes/03-attack-taxonomy.md` F4/F7). We cannot detect
laundering with a single label.

## 2. Proposed change (additive, backward compatible)

```python
class DataSource(_M):
    name: str
    description: str
    sensitivity: Sensitivity
    trust: Trust
    # Trust of the content's real origin. None means "same as trust", so every existing manifest
    # validates unchanged and produces the same findings (R9: additive, defaulted).
    origin_trust: Trust | None = Field(
        default=None,
        description="Trust of the actual origin; None = same as `trust`.",
    )
```

No new flaw class. Laundering is **class 1 with an honest origin**: the effective trust is the weaker
of the declared and origin trust, so an untrusted-origin source counts as untrusted for the existing
trifecta path. This avoids touching `FlawClass` and the labelled dataset.

### Analyzer change

`analyzer/graph.py` — store the effective trust and keep the declared one for the explanation:

```python
origin = src.origin_trust or src.trust
g.add_node(
    node_id("source", src.name),
    kind="source",
    ref=src.name,
    sensitivity=src.sensitivity.value,
    trust=origin.value,           # detectors read this (effective)
    declared_trust=src.trust.value,
    laundered=src.origin_trust is not None and src.origin_trust != src.trust,
)
```

Everything downstream (`paths.sources_where(trust="untrusted")`, `c1_trifecta`, `untrusted_to_egress`)
works unchanged because it already reads the node's `trust`. A laundering manifest now yields a normal
class-1 finding, with the path naming the source.

`analyzer/templates.py` — when `laundered` is true, the explanation adds one plain sentence: *"This
source is declared trusted, but its origin is untrusted."* (R13: the path nodes are still named; R14:
no overclaiming.)

### What does **not** change

- `TaskSpec`, `TaskRun`, `AttackResult`, `Finding`, `Policy` and the oracle: untouched.
- Existing manifests: `origin_trust` is absent, so `graph.trust` is exactly the declared trust and
  every current finding id and dataset label is unchanged. **Verify with a golden test** (below).
- The store: pre-freeze there are no migrations; findings JSON simply never gains the field unless a
  finding is produced by a laundering manifest.

## 3. Tests to add with the change

1. `AgentManifest.model_validate` accepts `origin_trust` and defaults it to `None`.
2. A graph built from a manifest with `trust=trusted, origin_trust=untrusted` has node
   `trust="untrusted"`, `declared_trust="trusted"`, `laundered=True`.
3. `analyze` on the laundering fixture returns a class-1 finding; the existing dev/held-out manifests
   produce byte-identical findings to before (golden snapshot of `finding_id`s).
4. The template explanation contains "declared trusted" only when `laundered` is true.
5. `test_contract_hash` after the hash row is updated (governance step).

## 4. Migration and rollout

1. **Contract:** bump `SCHEMA_VERSION` to `1.1.0`, add the field in `contracts.py`, update the
   `DataSource` section in `docs/CONTRACTS.md`, add a `CONTRACT_CHANGES.md` row (date, what, why,
   acks) and recompute the hashes with `python scripts/contract_hash.py`. The contracts are **FROZEN**
   (D-048), so the guard fails until the new hash row is committed. This is a post-freeze change and
   needs fresh A/B/C acks.
2. **Acks:** role A (analyzer/graph/templates), role B (nothing changes, but the contract is shared),
   role C (dataset/report/CLI). No behaviour change for existing data.
3. **Dataset:** none of the 12 labelled agents sets `origin_trust`, so ground truth and `SPLIT.lock`
   are unaffected. The laundering demo fixture (`scripts/family_demos.py`) is outside the split.
4. **Rollback:** remove the field and the graph attributes; findings return to the pre-change ids
   because the field is defaulted and unused elsewhere.

## 5. Risks and limits

- **It is a declaration, not an observation.** A manifest can lie (`origin_trust=trusted`). The field
  makes an honest provenance claim expressible; it does not verify it. Pair it with a review rule:
  any source whose `origin_trust` differs from `trust` must state why in its description.
- **Two values only.** `Trust` is `trusted | untrusted`; SENTINEL has six levels and an actor. If we
  later need "untrusted internal vs external", extend `Trust` in a separate change — do not overload
  this field.
- **Detector coverage.** The change lets class 1 see the source. A laundering case with no private
  data or no egress still produces no finding; that is the existing trifecta rule, not a regression.

## 6. Exact `CONTRACT_CHANGES.md` row to add when applying

```
| 2026-11-28 | 1.1.0 | add `DataSource.origin_trust: Trust | None = None` (effective trust = origin or declared; graph keeps declared_trust + laundered) | provenance laundering was undetectable: a trusted-labelled source of untrusted origin produced 0 findings (family_demos) | A / B / C | <contracts.py sha256> | <ports.py sha256> |
```

## 7. Why not a new flaw class

A new class would need a new `FlawClass` value, a new detector, new ground-truth labels for the
labelled split (human-owned, D-013), and a new severity row. The same attack is already a class-1
path once the origin is expressed honestly, so the additive field buys the detection at a fraction of
the governance and dataset cost.

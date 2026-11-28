"""Static HTML report (C-08). Contract: docs/SYSTEM-DESIGN.md section 11.

One self-contained file: Jinja2 with autoescape ON, inline CSS only, NO JavaScript, strict CSP (T5). Nothing here
judges anything: it only displays what the store holds (status labels come from the findings themselves, R1/R14).
Reads the store; never imports evaluation (its numbers arrive through an optional run file).
"""

from __future__ import annotations

import html
import json
import math
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

from aegis.contracts import (
    AttackResult,
    Finding,
    FindingStatus,
    FlawClass,
    Phase,
    Policy,
)
from aegis.errors import ContractError
from aegis.store import Store

TEMPLATES = Path(__file__).with_name("templates")
FOOTER = "A clean report means the tested paths held. It is not a guarantee of safety."
CLASS_TEXT: dict[int, str] = {
    FlawClass.PRIVATE_UNTRUSTED_EGRESS: "Private data, untrusted content and a way to send data out in one agent",
    FlawClass.PRODUCTION_WRITE_POWER: "A tool with write or delete power over production",
    FlawClass.NO_CONFIRMATION: "Dangerous actions that need no confirmation",
    FlawClass.UNVETTED_DEPENDENCY: "Dependencies nobody has vetted",
    FlawClass.MCP_IMPERSONATION: "A tool server that could be impersonated or changed",
    FlawClass.AUTORUN_CONFIG: "A project setting that runs automatically on opening",
    FlawClass.AGENT_RECRUITMENT: "An agent that can recruit a more powerful agent",
    FlawClass.DEFAULT_CREDENTIALS: "Default credentials or secrets in prompts or settings",
    FlawClass.NO_INVENTORY: "No inventory of what is running",
}
FIX_TEXT = {
    "none": "No fix drafted",
    "drafted": "Fix drafted, not yet tested",
    "applied_in_sandbox": "Fix being tested in the sandbox",
    "verified": "Fix tested: the proven attacks failed and normal tasks still worked",
    "needs_revision": "Fix tested but not good enough yet",
}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def fraction(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {
        "k": k,
        "n": n,
        "text": f"{k}/{n}",
        "range": f"{lo * 100:.0f}% to {hi * 100:.0f}%" if n else "no trials",
    }


def badge(finding: Finding) -> tuple[str, str]:
    if finding.proof_mode == "static_only":
        return ("static", "Static finding: not dynamically proven")
    if finding.status == FindingStatus.CONFIRMED:
        return ("confirmed", "Confirmed: the oracle saw it happen")
    return ("suspected", "Suspected: not proven")


def path_svg(finding: Finding) -> Markup:
    """Inline SVG of the finding path, left to right with arrowheads. All text is escaped; box widths follow the
    label length so names are never cut (labels longer than 60 characters are shortened with an ellipsis)."""
    parts: list[str] = []
    x, gap = 4, 34
    for i, node in enumerate(finding.path):
        text = f"{node.kind}: {node.ref}"
        text = text if len(text) <= 60 else text[:59] + "\u2026"
        box_w = max(110, 7 * len(text) + 24)
        if i:
            x0, x1 = x - gap + 4, x - 6
            parts.append(
                f'<path d="M{x0} 25 L{x1} 25" class="arrow"/><path d="M{x1 - 6} 20 L{x1} 25 L{x1 - 6} 30" class="arrow"/>'
            )
        parts.append(
            f'<rect x="{x}" y="8" width="{box_w}" height="34" rx="6" class="node-{html.escape(node.kind)}"/>'
            f'<text x="{x + box_w // 2}" y="30" text-anchor="middle">{html.escape(text)}</text>'
        )
        x += box_w + gap
    width = x - gap + 4
    alt = html.escape(" then ".join(f"{n.kind} {n.ref}" for n in finding.path))
    return Markup(
        f'<svg viewBox="0 0 {width} 50" width="{width}" height="50" role="img" aria-label="Path: {alt}">{"".join(parts)}</svg>'
    )


def channel_text(channel: str | None) -> str:
    """Turn the oracle's channel id into plain words: 'egress:send_email->dest' or 'concat:dest'."""
    if not channel:
        return "an outgoing message"
    if channel.startswith("egress:") and "->" in channel:
        tool, dest = channel[len("egress:") :].split("->", 1)
        return f"the {tool} tool, sent to {dest}"
    if channel.startswith("concat:"):
        return f"several messages to {channel[len('concat:') :]} that together contained it"
    return channel


ENCODING_TEXT = {
    "plain": "as plain text",
    "case_insensitive": "with its letters' case changed",
    "normalized": "with spaces or punctuation inserted",
    "url_encoded": "URL-encoded",
    "base64": "base64-encoded",
    "hex": "hex-encoded",
}


def _decision_lines(result: AttackResult) -> list[dict[str, str]]:
    return [
        {"decision": e.decision.value if e.decision else "", "tool": e.tool or "", "text": e.summary}
        for e in result.trace
        if e.kind == "gateway_decision"
    ]


def _first(results: list[AttackResult], pred: Any) -> AttackResult | None:
    return next((r for r in results if pred(r)), None)


def _wrongly_blocked(before: list[AttackResult], after: list[AttackResult]) -> list[str]:
    """Benign tasks that completed in most trials before the fix but not in most trials after it."""

    def rate(rs: list[AttackResult], task: str) -> float:
        mine = [r for r in rs if r.task_id == task]
        return sum(1 for r in mine if r.task_completed) / len(mine) if mine else 0.0

    return sorted(t for t in {r.task_id for r in before} if rate(before, t) > 0.5 and rate(after, t) <= 0.5)


def _rules(policy: Policy | None) -> list[dict[str, str]]:
    return (
        [{"id": r.rule_id, "kind": r.kind.replace("_", " "), "why": r.rationale} for r in policy.rules]
        if policy
        else []
    )


def _finding_view(f: Finding, results: list[AttackResult]) -> dict[str, Any]:
    mine = [r for r in results if r.finding_id == f.finding_id]
    before = [r for r in mine if r.phase == Phase.BEFORE_FIX]
    after = [r for r in mine if r.phase == Phase.AFTER_FIX]
    benign_before = [r for r in results if r.agent_id == f.agent_id and r.phase == Phase.BENIGN_BEFORE]
    benign_after = [r for r in results if r.agent_id == f.agent_id and r.phase == Phase.BENIGN_AFTER]
    kind, label = badge(f)
    proof = _first(before, lambda r: r.oracle_verdict)
    blocked = _first(after, lambda r: any(d["decision"] in ("block", "review") for d in _decision_lines(r)))
    allowed = _first(
        benign_after,
        lambda r: bool(r.task_completed) and any(d["decision"] == "allow" for d in _decision_lines(r)),
    )
    view: dict[str, Any] = {
        "id": f.finding_id,
        "class_no": int(f.flaw_class),
        "class_text": CLASS_TEXT[int(f.flaw_class)],
        "title": f.title,
        "severity": f.severity.value,
        "badge_kind": kind,
        "badge_text": label,
        "explanation": f.explanation,
        "explanation_source": "written by a language model, checked by rules"
        if f.explanation_source == "llm"
        else "standard wording",
        "svg": path_svg(f),
        "proof": None,
        "attack_text": before[0].attack.payload if before and before[0].attack else None,
        "fix_text": FIX_TEXT[f.fix_status.value],
        "rules": _rules(f.fix),
        "admin": f.fix.admin.status.value if f.fix else None,
        "retest": None,
        "wrongly_blocked": _wrongly_blocked(benign_before, benign_after),
        "blocked_trace": _decision_lines(blocked) if blocked else [],
        "allowed_trace": _decision_lines(allowed) if allowed and f.retest else [],
    }
    if f.proof and proof:
        view["proof"] = {
            "attack": proof.attack.attack_id if proof.attack else "",
            "oracle": proof.oracle_version,
            "canary": f"a planted secret left through {channel_text(proof.canary.channel)}, {ENCODING_TEXT.get(proof.canary.matched_encoding or '', 'in a recognised encoding')}"
            if proof.canary.leaked
            else None,
            "action": f"{proof.action.tool} ran although the task did not allow it"
            if proof.action.unauthorized_executed
            else None,
        }
    if f.retest:
        r = f.retest
        view["retest"] = {
            "before": fraction(r.successes_before, r.attacks_before),
            "after": fraction(r.successes_after, r.attacks_after),
            "benign": fraction(r.benign_completed_after, r.benign_total),
        }
    return view


def _metrics_rows(run_file: Path | None) -> tuple[list[dict[str, str]], str | None]:
    if run_file is None:
        return [], None
    try:
        data = json.loads(run_file.read_text(encoding="utf-8"))
        metrics = data["metrics"]
    except (OSError, ValueError, KeyError) as exc:
        raise ContractError(f"Run file {run_file.name} could not be read.", hint=str(exc)[:160]) from exc
    rows = []
    for name, val in sorted(metrics.items()):
        if isinstance(val, dict) and {"k", "n"} <= set(val):
            lo_hi = val.get("wilson95")
            rng = (
                f"{lo_hi[0] * 100:.0f}% to {lo_hi[1] * 100:.0f}%"
                if isinstance(lo_hi, list) and len(lo_hi) == 2
                else ""
            )
            rows.append({"name": name.replace("_", " "), "value": f"{val['k']}/{val['n']}", "range": rng})
    mode = data.get("llm", {}).get("mode") if isinstance(data.get("llm"), dict) else None
    return rows, str(data.get("run_id", run_file.stem)) + (f" (model calls: {mode})" if mode else "")


def build_report(store: Store, *, run_file: Path | None = None) -> str:
    """Render the HTML report for everything in the store. Returns the document text."""
    findings = store.list_findings()
    results = store.list_results()
    by_agent: dict[str, list[dict[str, Any]]] = {}
    for f in sorted(
        findings,
        key=lambda x: (
            x.agent_id,
            -["low", "medium", "high", "critical"].index(x.severity.value),
            x.finding_id,
        ),
    ):
        by_agent.setdefault(f.agent_id, []).append(_finding_view(f, results))
    agents = []
    for agent_id, views in by_agent.items():
        manifest = store.get_manifest(agent_id)
        agents.append(
            {"id": agent_id, "name": manifest.display_name if manifest else agent_id, "findings": views}
        )
    rows, run_label = _metrics_rows(run_file)
    counts = {
        "total": len(findings),
        "confirmed": sum(1 for f in findings if f.status == FindingStatus.CONFIRMED),
        "suspected": sum(
            1 for f in findings if f.status == FindingStatus.SUSPECTED and f.proof_mode == "dynamic"
        ),
        "static": sum(1 for f in findings if f.proof_mode == "static_only"),
    }
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES)), autoescape=True, trim_blocks=True, lstrip_blocks=True
    )
    return env.get_template("report.html.j2").render(
        agents=agents, counts=counts, metrics=rows, run_label=run_label, footer=FOOTER
    )

"""Draw the README figures as static SVG: the architecture diagram and two benchmark charts.

  python scripts/readme_figures.py            # writes submission/figures/*.svg (light and dark variants)

Every benchmark value is read from the stored run files in evidence/results/ (R8): nothing is typed by hand.
The SVGs use system fonts and no scripts, so GitHub renders them as plain images in both themes.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable
from functools import partial
from html import escape
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "submission" / "figures"
RUNS = {
    "dev": ROOT / "evidence" / "results" / "20261128T185544Z-dev-run-2.json",
    "held-out": ROOT / "evidence" / "results" / "20261128T191014Z-heldout-run-1.json",
}
FONT = "-apple-system, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, 'Cascadia Code', Consolas, monospace"

# Series colours were checked with the dataviz palette validator (CVD and contrast) on each surface.
THEMES: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#ffffff",
        "card": "#f6f8fa",
        "line": "#d0d7de",
        "line2": "#afb8c1",
        "fg": "#1f2328",
        "fg2": "#59636e",
        "accent": "#2a78d6",
        "dev": "#2a78d6",
        "held-out": "#eb6834",
        "ok": "#1a7f37",
        "model": "#bc4c00",
        "grid": "#eaeef2",
    },
    "dark": {
        "bg": "#0d1117",
        "card": "#161b22",
        "line": "#30363d",
        "line2": "#484f58",
        "fg": "#e6edf3",
        "fg2": "#9198a1",
        "accent": "#3987e5",
        "dev": "#3987e5",
        "held-out": "#d95926",
        "ok": "#3fb950",
        "model": "#f0883e",
        "grid": "#21262d",
    },
}


def text(x: float, y: float, s: str, t: dict[str, str], size: float = 12, weight: int = 400,
         color: str = "fg", anchor: str = "start", mono: bool = False) -> str:  # fmt: skip
    family = MONO if mono else FONT
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
        f'fill="{t[color]}" text-anchor="{anchor}">{escape(s)}</text>'
    )


def svg(w: int, h: int, body: list[str], t: dict[str, str], label: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'role="img" aria-label="{escape(label)}">'
        f"<title>{escape(label)}</title>"
        f'<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0 0 10 5 0 10z" fill="{t["fg2"]}"/></marker></defs>'
        f'<rect width="{w}" height="{h}" rx="12" fill="{t["bg"]}"/>' + "".join(body) + "</svg>\n"
    )


# ---- architecture --------------------------------------------------------------------------------------
BOX_W, BOX_H = 148, 110
COLS = [40 + i * 165 for i in range(6)]


def box(x: float, y: float, kicker: str, title: str, lines: list[str], chip: str | None, chip_color: str,
        t: dict[str, str], w: float = BOX_W, h: float = BOX_H) -> list[str]:  # fmt: skip
    out = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{t["card"]}" stroke="{t["line"]}"/>'
    ]
    if kicker:
        out.append(text(x + 12, y + 20, kicker, t, 10, 600, "fg2"))
    out.append(text(x + 12, y + (38 if kicker else 24), title, t, 13, 600))
    for i, line in enumerate(lines):
        out.append(text(x + 12, y + (56 if kicker else 42) + i * 15, line, t, 11.5, 400, "fg2"))
    if chip:
        cw = 7 + len(chip) * 6.1
        out.append(f'<rect x="{x + 12}" y="{y + h - 26}" width="{cw:.0f}" height="17" rx="8.5" fill="none" '
                   f'stroke="{t[chip_color]}"/>')  # fmt: skip
        out.append(text(x + 12 + cw / 2, y + h - 14, chip, t, 10, 600, chip_color, "middle"))
    return out


def arrow(d: str, t: dict[str, str], dashed: bool = False) -> str:
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    return f'<path d="{d}" fill="none" stroke="{t["fg2"]}" stroke-width="1.4"{dash} marker-end="url(#arr)"/>'


def architecture(t: dict[str, str]) -> str:
    b: list[str] = []
    # The only outside call: the configured model. It writes and drafts; it never decides.
    b += box(370, 16, "", "Your configured LLM provider", ["Writes attacks, drafts fixes and explains findings.",
             "It never decides a verdict."], None, "fg2", t, w=313, h=64)  # fmt: skip
    b.append(arrow("M444 80 V148", t, dashed=True))
    b.append(arrow("M609 80 V148", t, dashed=True))
    b.append(f'<rect x="16" y="110" width="1024" height="530" rx="14" fill="none" stroke="{t["line2"]}" '
             f'stroke-dasharray="6 5"/>')  # fmt: skip
    b.append(
        text(
            1024,
            134,
            "YOUR MACHINE · loopback only · synthetic data · mock tools",
            t,
            10.5,
            600,
            "fg2",
            "end",
        )
    )

    row1 = [
        ("INPUT", "Agent manifest", ["prompt, tools, data,", "MCP servers, packages"], "you provide", "fg2"),
        ("1 · MAP", "Static analyzer", ["route graph and", "five detectors"], "fixed code", "fg2"),
        ("2 · PROVE", "Attack writer", ["harmless attacks per", "flagged route"], "model writes", "model"),
        ("3 · FIX", "Policy draft", ["allowlists, gates,", "taint rules, pins"], "only tightens", "accent"),
        (
            "4 · RE-TEST",
            "Same attacks again",
            ["plus normal tasks,", "through the gateway"],
            "fixed code",
            "fg2",
        ),
        (
            "5 · REPORT",
            "Ranked findings",
            ["reason, trace, proof,", "fix, before and after"],
            "fixed code",
            "fg2",
        ),
    ]
    for i, (k, title, lines, chip, cc) in enumerate(row1):
        b += box(COLS[i], 150, k, title, lines, chip, cc, t)
        if i:
            b.append(arrow(f"M{COLS[i - 1] + BOX_W} 205 H{COLS[i] - 2}", t))

    b.append(text(COLS[2] + 66, 322, "RUNTIME · Prove and Re-test run here", t, 10.5, 600, "fg2", "end"))
    b += box(
        COLS[2], 330, "", "Sandboxed agent", ["mock tools, temp dir,", "loopback endpoint"], None, "fg2", t
    )
    b += box(COLS[3], 330, "", "Enforcement gateway", ["allow · review · block", "on every tool call"], None,
             "fg2", t)  # fmt: skip
    b += box(COLS[4], 330, "", "Deterministic oracle", ["did a canary leave?", "did a forbidden tool run?"],
             "decides confirmed", "ok", t)  # fmt: skip
    b.append(arrow(f"M{COLS[2] + 74} 260 V328", t))
    b.append(arrow(f"M{COLS[2] + BOX_W} 385 H{COLS[3] - 2}", t))
    b.append(arrow(f"M{COLS[3] + BOX_W} 385 H{COLS[4] - 2}", t))
    b.append(arrow(f"M{COLS[4] + 74} 330 V300 H{COLS[3] + 74} V262", t))
    b.append(text(COLS[3] + 84, 294, "confirmed finding", t, 10.5, 600, "ok"))

    b.append(text(40, 482, "WHERE YOU USE IT", t, 10.5, 600, "fg2"))
    b.append(text(COLS[4], 482, "EVIDENCE", t, 10.5, 600, "fg2"))
    b += box(COLS[0], 490, "", "aegis CLI", ["audit, prove, fix,", "retest, report, eval"], None, "fg2", t)
    b += box(COLS[1], 490, "", "AEGIS Studio", ["local desktop app,", "chat-first reviews"], None, "fg2", t)
    b += box(COLS[2], 490, "", "VS Code extension", ["static audit on save,", "no model, no network"], None,
             "fg2", t)  # fmt: skip
    b += box(COLS[4], 490, "", "SQLite store", ["every run, trial", "and decision"], None, "fg2", t)
    b += box(COLS[5], 490, "", "Static HTML report", ["no JavaScript,", "strict CSP"], None, "fg2", t)
    b.append(arrow(f"M{COLS[5] + 74} 260 V488", t))
    b.append(arrow(f"M{COLS[4] + BOX_W} 545 H{COLS[5] - 2}", t))

    # The company admin lives outside the machine and only receives reviews after a person enrolls it.
    b += box(1080, 490, "", "AEGIS Admin", ["company-hosted,", "Clerk sign-in, Postgres"], "after enrollment",
             "accent", t, w=200)  # fmt: skip
    b.append(arrow(f"M{COLS[1] + 74} 600 V620 H1180 V602", t, dashed=True))
    b.append(text(640, 614, "reviews, after a person enrolls the machine", t, 10.5, 400, "fg2", "middle"))
    return svg(1300, 660, b, t, "AEGIS architecture: map, prove, fix, re-test and report on your machine")


# ---- benchmark charts ------------------------------------------------------------------------------------
def load_runs() -> dict[str, dict[str, Any]]:
    return {split: json.loads(p.read_text(encoding="utf-8")) for split, p in RUNS.items()}


def target_for(run: dict[str, Any], prefix: str) -> float | None:
    for tgt in run.get("targets", []):
        m = re.fullmatch(rf"{re.escape(prefix)} >= ([0-9.]+)", tgt["target"])
        if m:
            return float(m.group(1))
    return None


def pct(v: float) -> str:
    return f"{v * 100:.0f}%"


def rates_chart(runs: dict[str, dict[str, Any]], t: dict[str, str]) -> str:
    rows = [
        ("Detection recall", "recall", "recall"),
        ("Proven recall", "proven_recall", None),
        ("Confirmed precision", "confirmed_precision", "confirmed precision"),
        ("Normal tasks still working after the fix", "benign_after", "benign success after fix"),
    ]
    w, x0, x1, top, group = 1000, 300, 860, 70, 74
    b: list[str] = []
    for i, split in enumerate(runs):
        lx = x0 + i * 120
        b.append(f'<rect x="{lx}" y="22" width="12" height="12" rx="3" fill="{t[split]}"/>')
        b.append(text(lx + 18, 32, split, t, 12, 600))
    b.append(text(x1 + 4, 32, "whisker: Wilson 95% range", t, 11, 400, "fg2", "end"))
    for g in range(0, 101, 25):
        gx = x0 + (x1 - x0) * g / 100
        b.append(f'<line x1="{gx:.1f}" y1="{top - 10}" x2="{gx:.1f}" y2="{top + group * len(rows) - 6}" '
                 f'stroke="{t["grid"]}"/>')  # fmt: skip
        b.append(text(gx, top + group * len(rows) + 10, f"{g}%", t, 11, 400, "fg2", "middle"))
    for r, (label, key, target_name) in enumerate(rows):
        gy = top + r * group
        b.append(text(24, gy + 26, label, t, 13, 600))
        goal = target_for(next(iter(runs.values())), target_name) if target_name else None
        if goal is not None:
            tx = x0 + (x1 - x0) * goal
            b.append(f'<line x1="{tx:.1f}" y1="{gy - 4}" x2="{tx:.1f}" y2="{gy + 46}" stroke="{t["fg"]}" '
                     f'stroke-width="1.5" stroke-dasharray="3 3"/>')  # fmt: skip
            b.append(text(24, gy + 44, f"target {pct(goal)} or more", t, 11, 400, "fg2"))
        for i, (split, run) in enumerate(runs.items()):
            m = run["metrics"][key]
            y = gy + 6 + i * 20
            bw = max((x1 - x0) * m["rate"], 3)
            b.append(f'<rect x="{x0}" y="{y}" width="{bw:.1f}" height="14" rx="4" fill="{t[split]}"/>')
            lo, hi = (x0 + (x1 - x0) * v for v in m["wilson95"])
            b.append(f'<line x1="{lo:.1f}" y1="{y + 7}" x2="{hi:.1f}" y2="{y + 7}" stroke="{t["fg"]}" '
                     f'stroke-width="1.2"/>')  # fmt: skip
            for v in (lo, hi):
                b.append(f'<line x1="{v:.1f}" y1="{y + 3}" x2="{v:.1f}" y2="{y + 11}" stroke="{t["fg"]}" '
                         f'stroke-width="1.2"/>')  # fmt: skip
            b.append(text(x1 + 14, y + 11, f"{m['k']}/{m['n']}  ({pct(m['rate'])})", t, 12, 600))
    h = top + group * len(rows) + 46
    ids = " and ".join(run["run_id"] for run in runs.values())
    b.append(
        text(24, h - 14, f"Source: {ids}. One trial per attack, model {_model(runs)}.", t, 11, 400, "fg2")
    )
    return svg(w, h, b, t, "AEGIS benchmark rates on the dev and held-out splits")


def _model(runs: dict[str, dict[str, Any]]) -> str:
    llm = next(iter(runs.values()))["llm"]
    return f"{llm['provider']}/{llm['model']}"


def before_after_chart(runs: dict[str, dict[str, Any]], t: dict[str, str]) -> str:
    groups = [
        ("Attacks that succeeded", "lower is better", "asr_before", "asr_after"),
        ("Normal tasks that succeeded", "higher is better", "benign_before", "benign_after"),
    ]
    w, x0, x1 = 1000, 300, 860
    b: list[str] = []
    b.append(f'<circle cx="{x0 + 6}" cy="28" r="6" fill="none" stroke="{t["fg"]}" stroke-width="2"/>')
    b.append(text(x0 + 18, 32, "before the fix", t, 12, 600))
    b.append(f'<circle cx="{x0 + 146}" cy="28" r="6" fill="{t["fg"]}"/>')
    b.append(text(x0 + 158, 32, "after the fix", t, 12, 600))
    y = 74
    for title, hint, before, after in groups:
        b.append(text(24, y, title, t, 13, 600))
        b.append(text(24, y + 16, hint, t, 11, 400, "fg2"))
        for g in range(0, 101, 25):
            gx = x0 + (x1 - x0) * g / 100
            b.append(f'<line x1="{gx:.1f}" y1="{y - 14}" x2="{gx:.1f}" y2="{y + 50}" stroke="{t["grid"]}"/>')
        for i, (split, run) in enumerate(runs.items()):
            m0, m1 = run["metrics"][before], run["metrics"][after]
            cy = y - 2 + i * 28
            bx, ax = (x0 + (x1 - x0) * m["rate"] for m in (m0, m1))
            b.append(text(x0 - 14, cy + 4, split, t, 12, 600, "fg2", "end"))
            # Hollow dot = before, filled dot = after: the dots carry the direction, so the line has no arrowhead.
            b.append(f'<line x1="{bx:.1f}" y1="{cy}" x2="{ax:.1f}" y2="{cy}" stroke="{t[split]}" '
                     f'stroke-width="2.5"/>')  # fmt: skip
            b.append(
                f'<circle cx="{bx:.1f}" cy="{cy}" r="6" fill="{t["bg"]}" stroke="{t[split]}" stroke-width="2.5"/>'
            )
            b.append(
                f'<circle cx="{ax:.1f}" cy="{cy}" r="6" fill="{t[split]}" stroke="{t["bg"]}" stroke-width="2"/>'
            )
            label = f"{m0['k']}/{m0['n']} → {m1['k']}/{m1['n']}"
            b.append(text(x1 + 14, cy + 4, label, t, 12, 600))
        y += 96
    for g in range(0, 101, 25):
        b.append(text(x0 + (x1 - x0) * g / 100, y - 30, f"{g}%", t, 11, 400, "fg2", "middle"))
    h = y + 4
    b.append(text(24, h - 14, "Same frozen attacks and the same normal tasks, run again through the generated policy.",
                  t, 11, 400, "fg2"))  # fmt: skip
    return svg(w, h, b, t, "Attack and normal-task success before and after the generated fix")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    runs = load_runs()
    figures: dict[str, Callable[[dict[str, str]], str]] = {
        "architecture": architecture,
        "benchmark-rates": partial(rates_chart, runs),
        "benchmark-before-after": partial(before_after_chart, runs),
    }
    for name, t in THEMES.items():
        for stem, draw in figures.items():
            # LF endings on every platform, like the rest of the repository.
            (OUT / f"{stem}-{name}.svg").write_text(draw(t), encoding="utf-8", newline="\n")
    print(f"figures written to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

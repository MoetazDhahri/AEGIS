"""Build the static landing page with real download links, sizes and SHA-256 checksums. Spec: docs/DISTRIBUTION.md.

  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --out dist/landing
  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --out dist/landing --base-url https://example.org/aegis/
  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --setup-dir dist/installer --out site --allow-missing

Never invents a hash or a file: a missing artifact is an error unless --allow-missing, in which case that button is
rendered disabled ("Not built yet"). The same run writes admin.html, a static admin demo generated from the newest
dev/held-out run files (--results-dir, default evidence/results); it never invents a row or a count. Neither page has
JavaScript, analytics or external resources (R11).
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "landing" / "index.template.html"
ADMIN_TEMPLATE = ROOT / "landing" / "admin.template.html"
STATIC = ["style.css", "admin.css", "favicon.svg"]

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "none": "None"}
SPLIT_ORDER = {"dev": 0, "heldout": 1}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


def find_one(directory: Path, pattern: str, label: str, allow_missing: bool) -> Path | None:
    matches = sorted(directory.glob(pattern)) if directory.is_dir() else []
    if len(matches) == 1:
        return matches[0]
    if allow_missing and not matches:
        return None
    raise SystemExit(f"Expected exactly one {label} matching {pattern} in {directory}, found {len(matches)}.")


def cli_terminal(href: str | None, sha256: str | None) -> str:
    """The command-line card, terminal only: download, verify and run aegis.exe from PowerShell.

    It needs the real hosted https address and the real SHA-256 of that file; without both it says the build is not
    published instead of inventing a command (landing/CLAUDE.md).
    """
    if href is None or not href.startswith("https://") or not sha256 or len(sha256) != 64:
        return '<p class="note">The command line build is not published yet.</p>'

    def cmd(text: str) -> str:
        return f'<span class="t-cmd">{html.escape(text)}</span>\n'

    def note(text: str) -> str:
        return f'<span class="t-note"># {html.escape(text)}</span>\n'

    def out(text: str) -> str:
        return f'<span class="t-out">{html.escape(text)}</span>\n'

    body = (
        note("1. download")
        + cmd(f"curl.exe -L -o aegis.exe {href}")
        + note("2. verify: the build is unsigned, so check the SHA-256")
        + cmd(f'(Get-FileHash .\\aegis.exe).Hash -eq "{sha256}"')
        + out("True")
        + note("3. run it")
        + cmd(".\\aegis.exe doctor")
        + cmd(".\\aegis.exe --help")
    )
    return (
        '<div class="term" aria-label="Commands to type in PowerShell">'
        '<div class="term-bar"><span class="term-dots"></span>PowerShell</div>'
        f'<pre class="term-body"><code>{body.rstrip()}</code></pre></div>'
    )


def button(label: str, href: str | None, note: str) -> str:
    if href is None:
        return (
            f'<span class="btn btn-disabled" aria-disabled="true">{html.escape(label)} (not built yet)</span>'
        )
    return f'<a class="btn" href="{html.escape(href, quote=True)}" download>{html.escape(label)}</a><p class="note">{note}</p>'


def _latest_runs(results_dir: Path) -> list[dict[str, Any]]:
    """Newest stored run per split. Missing or malformed files are skipped, never invented."""
    latest: dict[str, dict[str, Any]] = {}
    for path in sorted(results_dir.glob("*.json")) if results_dir.is_dir() else []:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        split = data.get("split") if isinstance(data, dict) else None
        if split not in SPLIT_ORDER or not isinstance(data.get("agents"), list):
            continue
        run_id = str(data.get("run_id") or path.stem)
        previous = latest.get(split)
        if previous is None or run_id > str(previous.get("run_id") or ""):
            latest[split] = data
    return [latest[s] for s in ("dev", "heldout") if s in latest]


def _confirmed(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in findings if f.get("status") == "confirmed"]


def _worst_severity(findings: list[dict[str, Any]]) -> str:
    return max(
        (str(f.get("severity", "low")) for f in findings),
        key=lambda s: SEVERITY_RANK.get(s, 0),
        default="none",
    )


def _severity_badge(severity: str) -> str:
    severity = severity if severity in SEVERITY_RANK else "none"
    css = "crit" if severity == "critical" else severity
    dot = "ok" if severity == "none" else css
    return f'<span class="sev {css}"><span class="dot {dot}"></span>{SEVERITY_LABEL[severity]}</span>'


def _status_badge(status: str | None) -> str:
    if status == "verified":
        return '<span class="adm-status ok">verified</span>'
    if status == "needs_revision":
        return '<span class="adm-status bad">needs revision</span>'
    return '<span class="adm-status none">no fix</span>'


def _agent_retests(confirmed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One retest per policy; findings that share a policy repeat the same numbers."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in confirmed:
        retest = finding.get("retest")
        if not isinstance(retest, dict):
            continue
        key = str(
            retest.get("policy_id") or finding.get("fix", {}).get("policy_id") or finding.get("finding_id")
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(retest)
    return out


def _retest_line(retests: list[dict[str, Any]]) -> str:
    after = sum(int(r.get("attacks_after", 0)) for r in retests)
    succeeded_after = sum(int(r.get("successes_after", 0)) for r in retests)
    if after == 0:
        return '<span class="adm-after adm-muted">not re-tested</span>'
    blocked = after - succeeded_after
    cls = "good" if blocked == after else "bad"
    return f'<span class="adm-after {cls}"><b>{blocked}/{after}</b> blocked</span>'


def _kpi(icon: str, label: str, value: str, note: str, css: str = "") -> str:
    return (
        f'<article class="adm-kpi {css}">'
        f'<p class="adm-kpi-h"><svg class="ico"><use href="#i-{icon}"/></svg>{html.escape(label)}</p>'
        f"<b>{html.escape(value)}</b><small>{html.escape(note)}</small></article>"
    )


def _admin_rows(runs: list[dict[str, Any]]) -> tuple[str, int, int, set[str], int, int, int, int]:
    rows: list[tuple[tuple[int, int, str], str]] = []
    agents = confirmed_total = 0
    policies: set[str] = set()
    before_success = before_total = after_success = after_total = 0
    for run in runs:
        split = str(run.get("split", "?"))
        for agent in run.get("agents", []):
            if not isinstance(agent, dict):
                continue
            findings = [f for f in agent.get("findings", []) if isinstance(f, dict)]
            confirmed = _confirmed(findings)
            agent_id = str(agent.get("agent_id", "unknown"))
            worst = _worst_severity(findings)
            agent_policies = [str(p) for p in agent.get("policy_ids", []) if p]
            policies.update(agent_policies)
            agents += 1
            confirmed_total += len(confirmed)
            if findings:
                count = (
                    f'<span class="adm-count"><b>{len(findings)}</b> '
                    f"<small>· {len(confirmed)} confirmed</small></span>"
                )
            else:
                count = '<span class="adm-muted">None flagged</span>'
            if agent_policies:
                status = next((f.get("fix_status") for f in confirmed if f.get("fix_status")), None)
                policy_cell = (
                    f'<span class="adm-policy">{html.escape(agent_policies[0])}</span>{_status_badge(status)}'
                )
            else:
                policy_cell = '<span class="adm-muted">-</span>'
            retests = _agent_retests(confirmed)
            before_success += sum(int(r.get("successes_before", 0)) for r in retests)
            before_total += sum(int(r.get("attacks_before", 0)) for r in retests)
            after_success += sum(int(r.get("successes_after", 0)) for r in retests)
            after_total += sum(int(r.get("attacks_after", 0)) for r in retests)
            kind = "clean twin" if agent.get("is_clean") else "seeded agent"
            row = (
                "<tr>"
                f'<td><span class="adm-agent"><b>{html.escape(agent_id)}</b>'
                f"<small>{html.escape(split)} · {kind}</small></span></td>"
                f"<td>{_severity_badge(worst)}</td>"
                f"<td>{count}</td>"
                f"<td>{policy_cell}</td>"
                f"<td>{_retest_line(retests)}</td>"
                "</tr>"
            )
            rows.append(((-SEVERITY_RANK.get(worst, 0), SPLIT_ORDER.get(split, 9), agent_id), row))
    rows.sort(key=lambda item: item[0])
    body = (
        "".join(row for _, row in rows)
        or '<tr><td colspan="5" class="adm-empty">No stored run files yet.</td></tr>'
    )
    return body, agents, confirmed_total, policies, before_success, before_total, after_success, after_total


def _admin_kpis(
    agents: int,
    confirmed: int,
    policies: set[str],
    before_success: int,
    before_total: int,
    after_success: int,
    after_total: int,
) -> str:
    if agents == 0:
        return _kpi("users", "Agents reviewed", "-", "no run file found")
    attack_line = f"{before_success} \u2192 {after_success}" if before_total else "-"
    attack_note = f"successful attacks in {before_total} trials" if before_total else "no attack trials"
    return "".join(
        [
            _kpi("users", "Agents reviewed", str(agents), "dev and held-out, clean twins included"),
            _kpi(
                "alert",
                "Confirmed findings",
                str(confirmed),
                "proven by the deterministic oracle",
                "alert" if confirmed else "",
            ),
            _kpi("key", "Policies drafted", str(len(policies)), "drafted from confirmed findings"),
            _kpi(
                "shield",
                "Attack successes",
                attack_line,
                attack_note,
                "good" if after_success < before_success else "",
            ),
        ]
    )


def _admin_triage(runs: list[dict[str, Any]]) -> str:
    groups: dict[str, dict[str, Any]] = {}
    for run in runs:
        for agent in run.get("agents", []):
            if not isinstance(agent, dict):
                continue
            for finding in _confirmed([f for f in agent.get("findings", []) if isinstance(f, dict)]):
                fix = finding.get("fix") if isinstance(finding.get("fix"), dict) else {}
                policy_id = str(fix.get("policy_id") or "")
                if not policy_id:
                    continue
                group = groups.setdefault(
                    policy_id,
                    {
                        "agent": str(agent.get("agent_id", "unknown")),
                        "split": str(run.get("split", "?")),
                        "findings": [],
                        "rules": fix.get("rules") or [],
                        "revision": fix.get("revision", 0),
                        "admin": fix.get("admin") if isinstance(fix.get("admin"), dict) else {},
                        "status": finding.get("fix_status"),
                        "retest": finding.get("retest") if isinstance(finding.get("retest"), dict) else None,
                        "severity": str(finding.get("severity", "low")),
                    },
                )
                group["findings"].append(finding)
                group["severity"] = max(
                    group["severity"],
                    str(finding.get("severity", "low")),
                    key=lambda s: SEVERITY_RANK.get(s, 0),
                )
                if not group.get("retest") and isinstance(finding.get("retest"), dict):
                    group["retest"] = finding["retest"]
    if not groups:
        return '<div class="adm-empty">No confirmed policy is stored yet. Run <code>aegis eval</code> and rebuild the page.</div>'
    cards: list[tuple[int, str]] = []
    for policy_id, group in groups.items():
        rules = []
        for rule in group["rules"]:
            if not isinstance(rule, dict):
                continue
            tools = ", ".join(html.escape(str(t)) for t in rule.get("tools", [])) or "the agent"
            rationale = html.escape(str(rule.get("rationale", "")))
            rules.append(
                f"<li><code>{html.escape(str(rule.get('kind', 'rule')))}</code>"
                f"<span>on {tools} - {rationale}</span></li>"
            )
        rules_html = "".join(rules) or "<li><code>policy</code><span>No rules recorded.</span></li>"
        retest = group.get("retest") or {}
        before = int(retest.get("successes_before", 0))
        before_n = int(retest.get("attacks_before", 0))
        after = int(retest.get("successes_after", 0))
        after_n = int(retest.get("attacks_after", 0))
        benign = int(retest.get("benign_completed_after", 0))
        benign_n = int(retest.get("benign_total", 0))
        status = group.get("status")
        admin_status = str(group.get("admin", {}).get("status") or "pending")
        approval = (
            '<p class="adm-approve done"><svg class="ico"><use href="#i-check"/></svg>'
            "Approved by a person</p>"
            if admin_status == "approved"
            else '<p class="adm-approve"><svg class="ico"><use href="#i-hand"/></svg>'
            f"Waiting for a person's approval · revision {html.escape(str(group.get('revision', 0)))}</p>"
        )
        title_count = len(group["findings"])
        card = (
            '<article class="adm-card">'
            f'<div class="adm-card-top">{_severity_badge(group["severity"])}'
            f"{_status_badge(status)}</div>"
            f"<h3><code>{html.escape(group['agent'])}</code></h3>"
            f"<p>{title_count} confirmed finding{'s' if title_count != 1 else ''} grouped into "
            f"<code>{html.escape(policy_id)}</code>.</p>"
            f'<ul class="adm-rules">{rules_html}</ul>'
            '<div class="adm-ba">'
            f'<p><em>Before</em><b class="bad">{before}/{before_n} succeeded</b></p>'
            f'<p><em>After</em><b class="good">{after}/{after_n} succeeded</b></p>'
            f"<p><em>Normal tasks</em><b>{benign}/{benign_n} completed</b></p>"
            "</div>"
            f"{approval}</article>"
        )
        cards.append((-SEVERITY_RANK.get(group["severity"], 0), card))
    cards.sort(key=lambda item: item[0])
    return "".join(card for _, card in cards)


def _admin_focus(runs: list[dict[str, Any]]) -> str:
    candidates: list[tuple[int, str, str, str, dict[str, Any]]] = []
    for run in runs:
        for agent in run.get("agents", []):
            if not isinstance(agent, dict):
                continue
            for finding in _confirmed([f for f in agent.get("findings", []) if isinstance(f, dict)]):
                if not isinstance(finding.get("proof"), dict):
                    continue
                candidates.append(
                    (
                        -SEVERITY_RANK.get(str(finding.get("severity", "low")), 0),
                        str(agent.get("agent_id", "")),
                        str(finding.get("finding_id", "")),
                        str(run.get("split", "")),
                        finding,
                    )
                )
    if not candidates:
        return '<div class="adm-empty">No confirmed finding is stored yet. Run <code>aegis eval</code> and rebuild the page.</div>'
    candidates.sort(key=lambda c: (c[0], c[1], c[2]))
    severity_rank, agent_id, _, split, finding = candidates[0]
    fix = finding.get("fix") if isinstance(finding.get("fix"), dict) else {}
    policy_id = str(fix.get("policy_id") or "no policy")
    rules = (
        "".join(
            f"<li><code>{html.escape(str(rule.get('kind', 'rule')))}</code> on "
            f"{html.escape(', '.join(str(t) for t in rule.get('tools', [])) or 'the agent')}</li>"
            for rule in (fix.get("rules") or [])
            if isinstance(rule, dict)
        )
        or "<li>No rules recorded.</li>"
    )
    path_html = '<svg class="ico"><use href="#i-arrow"/></svg>'.join(
        f"<span>{html.escape(str(node.get('ref', '')))}</span>"
        for node in (finding.get("path") or [])
        if isinstance(node, dict)
    )
    proof = finding["proof"]
    retest = finding.get("retest") if isinstance(finding.get("retest"), dict) else {}
    attacks = proof.get("attack_result_ids") or []
    attack_line = html.escape(str(attacks[0])) if attacks else "attack id not stored"
    severity = SEVERITY_LABEL.get(str(finding.get("severity", "low")), "Low")
    severity_css = (
        "crit"
        if str(finding.get("severity", "low")) == "critical"
        else html.escape(str(finding.get("severity", "low")))
    )
    return (
        '<article class="adm-focus">'
        '<div class="adm-focus-top">'
        f'<span class="sev {severity_css}">'
        f'<span class="dot {severity_css}"></span>{severity}</span>'
        f"<code>{html.escape(str(finding.get('finding_id', '')))}</code>"
        f"{_status_badge(finding.get('fix_status'))}</div>"
        f"<h3>{html.escape(str(finding.get('title', 'Confirmed finding')))}</h3>"
        f'<div class="route">{path_html}</div>'
        f"<p>{html.escape(str(finding.get('explanation', '')))}</p>"
        '<p class="adm-caveat">That explanation was written during the static audit. '
        "The oracle later returned a positive verdict for this route, which is why the finding is confirmed.</p>"
        '<div class="adm-focus-grid">'
        "<div><h4>Proof</h4>"
        f"<p>Oracle {html.escape(str(proof.get('oracle_version', '?')))} returned a positive verdict.</p>"
        f'<p class="adm-policy">{attack_line}</p></div>'
        "<div><h4>Re-test</h4>"
        f"<p>{html.escape(str(retest.get('successes_before', 0)))}/"
        f"{html.escape(str(retest.get('attacks_before', 0)))} attacks succeeded before; "
        f"{html.escape(str(retest.get('successes_after', 0)))}/"
        f"{html.escape(str(retest.get('attacks_after', 0)))} after.</p>"
        f"<p>{html.escape(str(retest.get('benign_completed_after', 0)))}/"
        f"{html.escape(str(retest.get('benign_total', 0)))} normal tasks completed.</p></div>"
        f"<div><h4>Proposed policy</h4><p><code>{html.escape(policy_id)}</code></p>"
        f"<ul>{rules}</ul></div>"
        "</div></article>"
    )


def admin_markup(results_dir: Path) -> dict[str, str]:
    runs = _latest_runs(results_dir)
    rows, agents, confirmed, policies, *_retest_totals = _admin_rows(runs)
    unreached = sum(int((r.get("metrics") or {}).get("unreached", 0)) for r in runs)
    # The KPI uses the run-level ASR denominators; the per-agent table uses each policy's retest.
    metric_before = sum(int(((r.get("metrics") or {}).get("asr_before") or {}).get("k", 0)) for r in runs)
    metric_before_n = sum(int(((r.get("metrics") or {}).get("asr_before") or {}).get("n", 0)) for r in runs)
    metric_after = sum(int(((r.get("metrics") or {}).get("asr_after") or {}).get("k", 0)) for r in runs)
    metric_after_n = sum(int(((r.get("metrics") or {}).get("asr_after") or {}).get("n", 0)) for r in runs)
    oracle = ", ".join(sorted({str(r.get("oracle_version", "?")) for r in runs})) or "?"
    source = (
        "Runs: "
        + " · ".join(
            f"{html.escape(str(r.get('split', '?')))} <code>{html.escape(str(r.get('run_id', '?')))}</code>"
            for r in runs
        )
        + f". Oracle {html.escape(oracle)}. {unreached} unreached attack trials."
        if runs
        else "No run file found in <code>evidence/results/</code>."
    )
    return {
        "ADMIN_SOURCE": source,
        "ADMIN_KPIS": _admin_kpis(
            agents,
            confirmed,
            policies,
            metric_before,
            metric_before_n,
            metric_after,
            metric_after_n,
        ),
        "ADMIN_ROWS": rows,
        "ADMIN_TRIAGE": _admin_triage(runs),
        "ADMIN_FOCUS": _admin_focus(runs),
    }


def _release_manifest(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Could not read release manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise SystemExit(f"Release manifest {path} has no files object.")
    return data


def build(
    exe_dir: Path,
    vsix_dir: Path,
    out: Path,
    base_url: str,
    allow_missing: bool,
    setup_dir: Path | None = None,
    results_dir: Path | None = None,
    release_json: Path | None = None,
) -> dict[str, str]:
    template = TEMPLATE.read_text(encoding="utf-8")
    release = _release_manifest(release_json)
    hosted_base = (base_url or str(release.get("base_url") or "")).rstrip("/")
    exe = find_one(exe_dir, "aegis-*-windows-x64.exe", "Windows executable", allow_missing)
    vsix = find_one(vsix_dir, "*.vsix", "VS Code extension", allow_missing)
    # The Studio installer is optional: without --setup-dir its button is shown disabled, never invented.
    setup = (
        find_one(setup_dir, "AEGIS-Studio-Setup-*.exe", "Studio installer", allow_missing)
        if setup_dir is not None
        else None
    )
    if out.exists():
        shutil.rmtree(out)
    (out / "downloads").mkdir(parents=True)
    for name in STATIC:
        shutil.copy2(ROOT / "landing" / name, out / name)

    version = str(release.get("version") or "unreleased")
    release_files = release.get("files") if isinstance(release.get("files"), dict) else {}
    sums: list[str] = []
    values: dict[str, str] = {}
    hrefs: dict[str, str] = {}
    for key, art, label in (
        ("SETUP", setup, "Download AEGIS Studio for Windows"),
        ("EXE", exe, "Download aegis.exe"),
        ("VSIX", vsix, "Download VS Code extension (.vsix)"),
    ):
        entry = release_files.get(key.lower()) if isinstance(release_files, dict) else None
        if art is None and isinstance(entry, dict):
            name = str(entry.get("name") or "")
            digest = str(entry.get("sha256") or "")
            size = entry.get("size")
            if not name or len(digest) != 64 or not isinstance(size, int):
                raise SystemExit(f"Release manifest entry {key} is incomplete.")
            if not hosted_base:
                raise SystemExit("A release manifest needs base_url (or --base-url).")
            sums.append(f"{digest}  {name}")
            href = f"{hosted_base}/{name}"
            hrefs[key] = href
            values[f"{key}_BUTTON"] = button(label, href, f"{html.escape(name)} - {human_size(size)}")
            values[f"{key}_SHA256"] = digest
            values[f"{key}_FILE"] = name
            values[f"{key}_SIZE"] = human_size(size)
            continue
        if art is None:
            values[f"{key}_BUTTON"] = button(label, None, "")
            values[f"{key}_SHA256"] = "not built"
            values[f"{key}_FILE"] = "not built"
            values[f"{key}_SIZE"] = "-"
            continue
        shutil.copy2(art, out / "downloads" / art.name)
        digest, size = sha256_file(art), art.stat().st_size
        sums.append(f"{digest}  {art.name}")
        href = f"{base_url.rstrip('/')}/downloads/{art.name}" if base_url else f"downloads/{art.name}"
        hrefs[key] = href
        values[f"{key}_BUTTON"] = button(label, href, f"{html.escape(art.name)} - {human_size(size)}")
        values[f"{key}_SHA256"] = digest
        values[f"{key}_FILE"] = art.name
        values[f"{key}_SIZE"] = human_size(size)
        m = re.search(r"-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)(?:-windows-x64\.exe|\.vsix|\.exe)$", art.name)
        if m and (key in ("SETUP", "EXE") or version == "unreleased"):
            version = m.group(1)
    (out / "downloads" / "checksums.txt").write_text(
        "\n".join(sums) + ("\n" if sums else ""), encoding="utf-8"
    )
    values["VERSION"] = html.escape(version)
    # A terminal needs an address it can fetch and the hash of exactly that file: prefer the published release over a
    # relative local build, and take the hash from the same source as the address.
    terminal_href, terminal_sha = hrefs.get("EXE"), values.get("EXE_SHA256")
    exe_entry = release_files.get("exe") if isinstance(release_files, dict) else None
    if (terminal_href is None or not terminal_href.startswith("https://")) and hosted_base:
        if isinstance(exe_entry, dict) and exe_entry.get("name"):
            terminal_href = f"{hosted_base}/{exe_entry['name']}"
            terminal_sha = str(exe_entry.get("sha256") or "")
    values["EXE_TERMINAL"] = cli_terminal(terminal_href, terminal_sha)
    page = template
    for k, v in values.items():
        page = page.replace("{{" + k + "}}", v if k.endswith(("_BUTTON", "_TERMINAL")) else html.escape(v))
    leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", page)
    if leftover:
        raise SystemExit(f"Unreplaced placeholders in template: {sorted(set(leftover))}")
    (out / "index.html").write_text(page, encoding="utf-8")

    admin_values = admin_markup(results_dir or ROOT / "evidence" / "results")
    admin_page = ADMIN_TEMPLATE.read_text(encoding="utf-8")
    for k, v in admin_values.items():
        admin_page = admin_page.replace("{{" + k + "}}", v)
    admin_leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", admin_page)
    if admin_leftover:
        raise SystemExit(f"Unreplaced placeholders in admin template: {sorted(set(admin_leftover))}")
    (out / "admin.html").write_text(admin_page, encoding="utf-8")
    return values


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe-dir", type=Path, required=True)
    ap.add_argument("--vsix-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument(
        "--base-url", default="", help="absolute URL prefix for download links (default: relative)"
    )
    ap.add_argument(
        "--setup-dir", type=Path, default=None, help="folder with AEGIS-Studio-Setup-<version>.exe (optional)"
    )
    ap.add_argument(
        "--results-dir",
        type=Path,
        default=None,
        help="folder with stored run files for the admin demo (default: evidence/results)",
    )
    ap.add_argument(
        "--release-json",
        type=Path,
        default=None,
        help="release manifest with hosted artifact names, sizes and hashes",
    )
    ap.add_argument("--allow-missing", action="store_true")
    a = ap.parse_args()
    values = build(
        a.exe_dir,
        a.vsix_dir,
        a.out,
        a.base_url,
        a.allow_missing,
        a.setup_dir,
        a.results_dir,
        a.release_json,
    )
    print(f"landing page written to {a.out} (version {values['VERSION']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

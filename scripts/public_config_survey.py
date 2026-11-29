"""Static survey of public MCP configuration files: how often do real configs run unpinned packages?

  python scripts/public_config_survey.py DATA_DIR [--out-json F] [--out-md F] [--git-sha SHA] [--show-servers]

DATA_DIR holds files fetched beforehand (``index.json`` lists repository, path and blob sha for each ``NNNN.txt``).
This script never touches the network and never runs anything it reads: files are parsed as JSON text.

What it measures, with AEGIS's own deterministic code (``cli.studio.ingest`` for the MCP facts, ``analyzer`` for the
class-5 detector): server pins, auto-approve settings, auto-install flags, remote servers. It is a prevalence and
robustness check on real input. It is NOT a recall or precision measurement: these files have no ground truth, and
no attack is ever run (R4). Only counts and source references are written, never third-party file contents (R3).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from aegis import __version__  # noqa: E402
from aegis.agents.registry_mock import MockRegistry  # noqa: E402
from aegis.analyzer import StaticAnalyzer  # noqa: E402
from aegis.analyzer.rules.known_servers import lookalike_of  # noqa: E402
from aegis.cli.studio.ingest import compose_manifest, discover  # noqa: E402
from aegis.contracts import AgentManifest  # noqa: E402
from aegis.evaluation.metrics import Proportion  # noqa: E402

PACKAGE_LAUNCHERS = frozenset({"npx", "bunx", "uvx", "pipx"})  # a package name plus an optional version
AUTO_INSTALL_LAUNCHERS = frozenset({"npx", "bunx"})
AUTO_INSTALL_FLAGS = frozenset({"-y", "--yes"})
PROCEDURE = (
    "GitHub code search, one query per file name, term 'mcpServers', default ranking order. Kept: exact file names, "
    "public non-fork repositories, one file per repository, files of at most 200 KB. Each file was fetched by its "
    "immutable blob sha as inert text. The first 100 distinct repositories were kept."
)
LIMITATIONS = [
    "Not a random sample: GitHub's ranking decides which repositories appear.",
    "Many files are example configurations meant to be copied, not live deployments. That is still relevant: "
    "examples teach the setup people copy.",
    "'Unpinned' means the config does not state an exact version. It says nothing about what the package does.",
    "There is no ground truth for these files, so this reports how common things are, not detection accuracy.",
    "Only the part of AEGIS that needs no model was used. Routes from untrusted input to a tool need the agent's "
    "tools and data sources, which a bare config does not contain.",
    "The class-5 look-alike check compares names with a small synthetic list, so it is not interpreted here.",
]


def launcher_of(cfg: dict[str, Any]) -> str:
    cmd = str(cfg.get("command") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".cmd", ".exe", ".bat"):
        cmd = cmd.removesuffix(ext)
    if not cmd and cfg.get("url"):
        return "remote"
    return cmd or "unknown"


def analyse(text: str, filename: str, registry: MockRegistry, n: int) -> dict[str, Any]:
    """Facts about one config file. Contains no text from the file."""
    inv = discover([{"path": filename, "text": text}])
    out: dict[str, Any] = {"servers": [], "valid": False, "class5": 0, "loaded": False, "lookalike": 0}
    try:
        data = json.loads(text)
    except ValueError:
        return out
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return out
    out["valid"] = True
    facts = {s["name"]: s for s in inv.servers}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        launcher = launcher_of(cfg)
        args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]
        found = facts.get(str(name)[:64], {})
        out["servers"].append(
            {
                "launcher": launcher,
                "package": found.get("package") if launcher in PACKAGE_LAUNCHERS else None,
                "pinned": bool(found.get("pinned_version")) if launcher in PACKAGE_LAUNCHERS else None,
                "auto_install": launcher in AUTO_INSTALL_LAUNCHERS
                and any(a in AUTO_INSTALL_FLAGS for a in args),
                "auto_approve": bool(found.get("auto_approve")),
                "args_preview": " ".join([launcher, *args])[:110],
            }
        )
    # Run the real class-5 detector on the package-launched servers (remote servers cannot be pinned by the user).
    inv.servers = [s for s in inv.servers if s["name"] in {k for k, v in servers.items() if isinstance(v, dict)
                   and launcher_of(v) in PACKAGE_LAUNCHERS}]  # fmt: skip
    if inv.servers:
        try:
            manifest = AgentManifest.model_validate(
                compose_manifest(f"survey_{n:04d}", f"survey {n}", inv, None)
            )
        except ValueError:
            return out
        out["loaded"] = True
        out["class5"] = sum(1 for f in StaticAnalyzer().analyze(manifest, registry) if int(f.flaw_class) == 5)
        out["lookalike"] = sum(1 for s in inv.servers if lookalike_of(s["package"] or s["name"]) is not None)
    return out


def prop(k: int, n: int) -> dict[str, Any]:
    p = Proportion.of(k, n)
    return {"k": p.k, "n": p.n, "rate": p.rate, "wilson95": list(p.wilson95) if p.wilson95 else None}


def survey(data_dir: Path, git_sha: str) -> dict[str, Any]:
    index = json.loads((data_dir / "index.json").read_text(encoding="utf-8"))
    registry = MockRegistry.from_file(ROOT / "data" / "mock_registry.json")
    files = []
    for n, item in enumerate(index["files"]):
        text = (data_dir / item["file"]).read_text(encoding="utf-8", errors="replace")
        files.append({**item, **analyse(text, PurePosixPath(item["path"]).name, registry, n)})
    srv = [s for f in files for s in f["servers"]]
    pkg = [s for s in srv if s["launcher"] in PACKAGE_LAUNCHERS]
    auto = [s for s in pkg if s["launcher"] in AUTO_INSTALL_LAUNCHERS]
    with_servers = [f for f in files if f["servers"]]
    loaded = [f for f in files if f["loaded"]]
    unpinned_files = [f for f in with_servers if any(s["pinned"] is False for s in f["servers"])]
    direct_flagged = sum(1 for f in loaded for s in f["servers"] if s["pinned"] is False)
    names = Counter(PurePosixPath(f["path"]).name for f in files)
    review_file = data_dir / "manual-review.json"
    manual = json.loads(review_file.read_text(encoding="utf-8")) if review_file.exists() else None
    return {
        "schema_version": "1.0.0",
        "kind": "public-mcp-config-survey",
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "aegis_version": __version__,
        "aegis_git_sha": git_sha,
        "procedure": PROCEDURE,
        "queries": index["queries"],
        "composition": dict(sorted(names.items())),
        "totals": {
            "files": len(files),
            "files_not_valid_json_or_no_servers": len(files) - len(with_servers),
            "files_with_servers": len(with_servers),
            "servers": len(srv),
            "servers_by_launcher": dict(Counter(s["launcher"] for s in srv).most_common()),
        },
        "measures": {
            "servers_launched_by_package": prop(len(pkg), len(srv)),
            "servers_remote": prop(sum(1 for s in srv if s["launcher"] == "remote"), len(srv)),
            "package_servers_unpinned": prop(sum(1 for s in pkg if s["pinned"] is False), len(pkg)),
            "npx_bunx_servers_with_auto_install_flag": prop(
                sum(1 for s in auto if s["auto_install"]), len(auto)
            ),
            "servers_with_auto_approve_setting": prop(sum(1 for s in srv if s["auto_approve"]), len(srv)),
            "servers_run_as_docker_images_not_evaluated": prop(
                sum(1 for s in srv if s["launcher"] == "docker"), len(srv)
            ),
            "files_with_at_least_one_unpinned_package_server": prop(len(unpinned_files), len(with_servers)),
        },
        "analyzer_check": {
            "files_loaded_into_the_analyzer": len(loaded),
            "class5_findings": sum(f["class5"] for f in loaded),
            "servers_unpinned_counted_directly": direct_flagged,
            "servers_matching_the_synthetic_lookalike_list": sum(f["lookalike"] for f in loaded),
            "all_findings_are_suspected": True,
        },
        "manual_review": manual,
        "limitations": LIMITATIONS,
        "sources": [{k: f[k] for k in ("repository", "path", "blob_sha")} for f in files],
        "_servers": [s for f in files for s in f["servers"]],
    }


def pct(m: dict[str, Any]) -> str:
    if m["rate"] is None:
        return "n/a"
    lo, hi = m["wilson95"]
    return f"{m['k']}/{m['n']} ({m['rate'] * 100:.0f}%, 95% range {lo * 100:.0f}% to {hi * 100:.0f}%)"


def manual_section(r: dict[str, Any]) -> str:
    mr = r.get("manual_review")
    if not mr:
        return ""
    notes = "\n".join(f"- {x}" for x in mr.get("notes", []))
    gaps = "\n".join(f"- {x}" for x in mr.get("blind_spots", []))
    return f"""## Checking the parser by hand

{mr["method"]} Reviewed: {mr["reviewed"]}. Same verdict: {mr["agree"]}. Different: {mr["reviewed"] - mr["agree"]}.

{notes}

## A concrete miss

{gaps}

"""


def markdown(r: dict[str, Any]) -> str:
    m, t, a = r["measures"], r["totals"], r["analyzer_check"]
    rows = [
        ("Servers started from a package (npx, bunx, uvx, pipx)", m["servers_launched_by_package"]),
        ("Servers that are remote addresses", m["servers_remote"]),
        ("Package servers with no exact version", m["package_servers_unpinned"]),
        ("npx and bunx servers installed with -y or --yes", m["npx_bunx_servers_with_auto_install_flag"]),
        ("Servers with an auto-approve setting", m["servers_with_auto_approve_setting"]),
        (
            "Servers run as Docker images (image tags are **not** checked by AEGIS)",
            m["servers_run_as_docker_images_not_evaluated"],
        ),
        (
            "Files with at least one unpinned package server",
            m["files_with_at_least_one_unpinned_package_server"],
        ),
    ]
    table = "\n".join(f"| {label} | {pct(v)} |" for label, v in rows)
    comp = ", ".join(f"{n} x `{k}`" for k, n in r["composition"].items())
    lims = "\n".join(f"- {x}" for x in r["limitations"])
    return f"""# Public MCP configuration survey

What does AEGIS see when it reads real configuration files from public GitHub repositories? This is a static,
read-only survey. **No attack was run against anything.** It reports how common some risky settings are, not how
accurate AEGIS is: these files have no ground truth.

- Generated by `scripts/public_config_survey.py` from `submission/survey/public-mcp-survey.json`
  (AEGIS {r["aegis_version"]}, git `{r["aegis_git_sha"][:10]}`, {r["created"]}).
- Sample: {t["files"]} files from {t["files"]} distinct public repositories ({comp}).
  {t["files_with_servers"]} contained at least one MCP server; {t["files_not_valid_json_or_no_servers"]} did not parse or had none.
- Servers read: {t["servers"]}.

## Results

| Measure | Result |
|---|---|
{table}

Launchers seen: {", ".join(f"{k} {n}" for k, n in t["servers_by_launcher"].items())}.

## Does the analyzer cope with real input?

{a["files_loaded_into_the_analyzer"]} files with package servers were turned into agent descriptions and passed to the real
class-5 detector. It raised {a["class5_findings"]} class-5 findings; counting unpinned servers directly gives
{a["servers_unpinned_counted_directly"]}. Every finding stays *suspected*, because nothing was proven.

{manual_section(r)}## How the sample was chosen

{r["procedure"]}

## Limitations

{lims}

## Reproduce it

```powershell
python scripts\\public_config_survey.py <folder with the fetched files and index.json> `
  --out-json submission\\survey\\public-mcp-survey.json --out-md submission\\survey\\PUBLIC-MCP-SURVEY.md
```

The sources (repository, path, blob sha) are listed in the JSON file. Third-party file contents are not stored here;
fetch them again by blob sha with the GitHub API.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("data_dir", type=Path)
    ap.add_argument("--out-json", type=Path)
    ap.add_argument("--out-md", type=Path)
    ap.add_argument("--git-sha", default="")
    ap.add_argument(
        "--show-servers", action="store_true", help="print one compact line per server (review aid)"
    )
    a = ap.parse_args()
    sha = a.git_sha
    git = shutil.which("git")
    if not sha and git:
        try:
            sha = subprocess.run(  # noqa: S603 - fixed arguments, no input from the data files
                [git, "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            sha = ""
    sha = sha or "unknown"
    result = survey(a.data_dir, sha)
    servers = result.pop("_servers")
    if a.show_servers:
        for s in servers:
            print(
                f"{'PIN ' if s['pinned'] else ('UNP ' if s['pinned'] is False else '--- ')}{s['args_preview']}"
            )
    if a.out_json:
        a.out_json.parent.mkdir(parents=True, exist_ok=True)
        a.out_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    if a.out_md:
        a.out_md.parent.mkdir(parents=True, exist_ok=True)
        a.out_md.write_text(markdown(result), encoding="utf-8", newline="\n")
    m = result["measures"]
    print(f"files {result['totals']['files']}, servers {result['totals']['servers']}")
    for k, v in m.items():
        print(f"  {k}: {pct(v)}")
    print("  analyzer:", result["analyzer_check"])
    return 0


if __name__ == "__main__":
    sys.exit(main())

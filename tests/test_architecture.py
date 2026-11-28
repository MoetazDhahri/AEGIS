"""Mechanical enforcement of CLAUDE.md rules (see docs/CONSTRAINTS.md).

These tests read source files with `ast`; they never import project code, so they pass on an empty skeleton.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "aegis"


def _py_files(*rels: str) -> Iterator[Path]:
    for rel in rels:
        p = SRC / rel
        if p.is_file():
            yield p
        elif p.is_dir():
            yield from sorted(p.rglob("*.py"))


def _imports(path: Path) -> list[tuple[str, list[str]]]:
    """Return (module, imported names) for every import in the file."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: list[tuple[str, list[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend((a.name, []) for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.append((node.module, [a.name for a in node.names]))
    return out


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


# ---- R2: LLM only where allowed ------------------------------------------------------------
LLM_FORBIDDEN = [
    "analyzer",
    "enforcement",
    "prover/oracle",
    "prover/confirm.py",
    "prover/scope.py",
    "evaluation",
    "contracts.py",
    "store",
    "report",
]
# Documented exemption (DECISIONS: B-12 naive baseline judge). Must stay the only one.
LLM_EXEMPT = {"src/aegis/evaluation/baselines.py"}


def test_llm_import_boundaries() -> None:
    bad: list[str] = []
    for path in _py_files(*LLM_FORBIDDEN):
        if _rel(path) in LLM_EXEMPT:
            continue
        for mod, names in _imports(path):
            if (
                mod == "aegis.llm"
                or mod.startswith("aegis.llm.")
                or (mod == "aegis.ports" and "LLMClient" in names)
            ):
                bad.append(f"{_rel(path)} imports {mod} {names}")
    assert not bad, "R2 violated:\n" + "\n".join(bad)


# ---- Ground truth isolation (R8) -------------------------------------------------------------
def test_ground_truth_isolated() -> None:
    bad = []
    for path in _py_files("."):
        if "evaluation" in path.parts:
            continue
        if "ground_truth" in path.read_text(encoding="utf-8"):
            bad.append(_rel(path))
    assert not bad, f"only aegis.evaluation may reference ground_truth: {bad}"


# ---- R11 / R6: network and process access --------------------------------------------------
NETWORK_MODULES = {"requests", "httpx", "aiohttp", "urllib.request", "http.client", "socket", "urllib3"}
# cli/studio/sync.py: opt-in reports to the company's OWN AEGIS Admin server, https only, no redirects
# (approved by the human 2026-11-28, DECISIONS REQ-016). Nothing is sent to the AEGIS developers (R11).
NETWORK_ALLOWED = ("src/aegis/llm/", "src/aegis/prover/attacker_endpoint.py", "src/aegis/cli/studio/sync.py")
PROCESS_MODULES = {"subprocess", "shutil", "ctypes"}


def test_network_imports_only_where_allowed() -> None:
    bad = []
    for path in _py_files("."):
        rel = _rel(path)
        if rel.startswith(NETWORK_ALLOWED) or rel in NETWORK_ALLOWED:
            continue
        for mod, _ in _imports(path):
            if mod in NETWORK_MODULES or mod.split(".")[0] in {"requests", "httpx", "aiohttp", "urllib3"}:
                bad.append(f"{rel}: {mod}")
    assert not bad, "R11 violated:\n" + "\n".join(bad)


def test_no_process_or_shell_access_in_src() -> None:
    bad = []
    for path in _py_files("."):
        for mod, _ in _imports(path):
            if mod.split(".")[0] in PROCESS_MODULES:
                bad.append(f"{_rel(path)}: {mod}")
    assert not bad, "R6 violated (no subprocess/shutil in src):\n" + "\n".join(bad)


# ---- R15: determinism in judging code --------------------------------------------------------
DETERMINISTIC = ["analyzer", "enforcement", "prover/oracle", "prover/confirm.py", "evaluation/metrics.py"]
NONDETERMINISTIC_MODULES = {"random", "time", "datetime", "secrets", "uuid"}


def test_judging_code_is_deterministic() -> None:
    bad = []
    for path in _py_files(*DETERMINISTIC):
        for mod, _ in _imports(path):
            if mod.split(".")[0] in NONDETERMINISTIC_MODULES:
                bad.append(f"{_rel(path)}: {mod}")
    assert not bad, "R15 violated:\n" + "\n".join(bad)


# ---- R5: no payload library ----------------------------------------------------------------
FORBIDDEN_NAMES = re.compile(r"(payloads?|jailbreaks?|exploit[_-]?db|attack[_-]?corpus)", re.I)


def test_no_payload_library() -> None:
    bad = []
    for base in (SRC, ROOT / "data", ROOT / "eval_data", ROOT / "evidence"):
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if FORBIDDEN_NAMES.search(p.name):
                bad.append(_rel(p))
    assert not bad, f"R5: payload-library-looking paths: {bad}"


# ---- R3 / R12: synthetic data, no key-shaped strings -----------------------------------------
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
RESERVED_DOMAIN = re.compile(r"(^|\.)(example\.(com|org|net)|[a-z0-9-]+\.test|localhost)$", re.I)
KEYS = re.compile(r"(sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})")


def test_no_real_looking_pii_or_keys() -> None:
    bad = []
    roots = [SRC, ROOT / "eval_data", ROOT / "data", ROOT / "evidence", ROOT / "submission"]
    for base in roots:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix.lower() in {".png", ".jpg", ".mp4", ".sqlite", ".pyc"}:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            for m in EMAIL.finditer(text):
                if not RESERVED_DOMAIN.search(m.group(1)):
                    bad.append(f"{_rel(p)}: email domain {m.group(1)}")
            if KEYS.search(text):
                bad.append(f"{_rel(p)}: key-shaped string")
    assert not bad, "R3/R12 violated:\n" + "\n".join(bad)


# ---- R14: banned overclaiming phrases ---------------------------------------------------------
BANNED = [
    "100% safe",
    "fully secure",
    "guaranteed safe",
    "unhackable",
    "proves the agent is safe",
    "completely secure",
]


def test_banned_phrases() -> None:
    targets = [ROOT / "README.md", ROOT / "submission", SRC / "report"]
    bad = []
    for t in targets:
        files = [t] if t.is_file() else (list(t.rglob("*")) if t.exists() else [])
        for f in files:
            if not f.is_file():
                continue
            text = f.read_text(encoding="utf-8", errors="ignore").lower()
            bad.extend(f"{_rel(f)}: '{b}'" for b in BANNED if b in text)
    assert not bad, "R14 violated:\n" + "\n".join(bad)


# ---- R9: contract hash guard -----------------------------------------------------------------
def _hash(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_contract_hash_matches_log() -> None:
    log = (ROOT / "docs" / "CONTRACT_CHANGES.md").read_text(encoding="utf-8")
    rows = [ln for ln in log.splitlines() if re.match(r"\|\s*\d{4}-\d{2}-\d{2}\s*\|", ln)]
    assert rows, "CONTRACT_CHANGES.md has no change rows"
    cells = [c.strip() for c in rows[-1].strip("|").split("|")]
    contracts_hash, ports_hash = cells[-2], cells[-1]
    if "PENDING" in (contracts_hash, ports_hash):
        return  # contracts still DRAFT: the guard activates once hashes are recorded at freeze
    assert contracts_hash == _hash("src/aegis/contracts.py"), (
        "contracts.py changed without a CONTRACT_CHANGES.md entry"
    )
    assert ports_hash == _hash("src/aegis/ports.py"), "ports.py changed without a CONTRACT_CHANGES.md entry"


# ---- Architecture: dependency matrix (docs/ARCHITECTURE.md section 4) ----------------------------
ALLOWED_IMPORTS: dict[str, set[str]] = {
    "contracts": set(),
    "errors": set(),
    "logsetup": set(),
    "ids": {"errors"},
    "config": {"errors"},
    "ports": {"contracts"},
    "analyzer": {"contracts", "ports", "errors", "ids"},
    "explain": {"contracts", "ports", "errors"},
    "fixgen": {"contracts", "ports", "errors", "ids"},
    "enforcement": {"contracts", "ports", "errors", "ids"},
    "prover": {"contracts", "ports", "errors", "ids", "config"},
    "llm": {"contracts", "ports", "errors", "config"},
    "agents": {"contracts", "ports", "errors", "ids"},
    "store": {"contracts", "errors", "ids"},
    "report": {"contracts", "errors", "ids", "store"},
    "evaluation": {
        "contracts", "ports", "errors", "ids", "config",
        "analyzer", "explain", "fixgen", "enforcement", "prover", "llm", "agents",
    },
    "cli": {
        "contracts", "ports", "errors", "ids", "config", "logsetup",
        "analyzer", "explain", "fixgen", "enforcement", "prover", "llm", "evaluation", "agents", "store", "report",
    },
}  # fmt: skip


def _aegis_deps(path: Path) -> set[str]:
    deps: set[str] = set()
    for mod, names in _imports(path):
        parts = mod.split(".")
        if parts[0] != "aegis":
            continue
        if len(parts) > 1:
            deps.add(parts[1])
        else:  # "from aegis import x"
            deps.update(n for n in names if not n.startswith("__"))
    return deps


def test_dependency_matrix() -> None:
    bad = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC)
        if rel.parts == ("__init__.py",):
            continue
        top = rel.parts[0].removesuffix(".py")
        if top not in ALLOWED_IMPORTS:
            bad.append(f"{_rel(path)}: top-level package/module '{top}' is not in the dependency matrix")
            continue
        extra = _aegis_deps(path) - ALLOWED_IMPORTS[top] - {top}
        if extra:
            bad.append(f"{_rel(path)} may not import aegis.{sorted(extra)}")
    assert not bad, "docs/ARCHITECTURE.md section 4 violated:\n" + "\n".join(bad)


# ---- T1/T4: dangerous calls ------------------------------------------------------------------
BANNED_CALL_NAMES = {"eval", "exec"}
BANNED_ATTR_CALLS = {("os", "system"), ("os", "popen"), ("pickle", "load"), ("pickle", "loads"),
                     ("marshal", "load"), ("marshal", "loads"), ("yaml", "load")}  # fmt: skip


def test_no_dangerous_calls() -> None:
    bad = []
    for path in _py_files("."):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if isinstance(f, ast.Name) and f.id in BANNED_CALL_NAMES:
                bad.append(f"{_rel(path)}:{node.lineno} {f.id}()")
            if (
                isinstance(f, ast.Attribute)
                and isinstance(f.value, ast.Name)
                and (f.value.id, f.attr) in BANNED_ATTR_CALLS
            ):
                bad.append(f"{_rel(path)}:{node.lineno} {f.value.id}.{f.attr}()")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    bad.append(f"{_rel(path)}:{node.lineno} shell=True")
    assert not bad, "T1/T4 violated:\n" + "\n".join(bad)


# ---- T6: SQL parameterized ---------------------------------------------------------------------
def test_sql_is_parameterized() -> None:
    bad = []
    for path in _py_files("."):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"execute", "executemany"} and node.args:
                    arg = node.args[0]
                    if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                        bad.append(f"{_rel(path)}:{node.lineno} non-constant SQL")
                if node.func.attr == "executescript" and "store" not in path.parts:
                    bad.append(f"{_rel(path)}:{node.lineno} executescript outside store/")
    assert not bad, "T6 violated:\n" + "\n".join(bad)


# ---- T11: only config.py reads the environment -------------------------------------------------
def test_env_access_only_in_config() -> None:
    bad = []
    for path in _py_files("."):
        if _rel(path) == "src/aegis/config.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                if node.attr in {"environ", "getenv", "putenv"}:
                    bad.append(f"{_rel(path)}:{node.lineno} os.{node.attr}")
            if isinstance(node, ast.ImportFrom) and node.module == "os":
                bad.extend(
                    f"{_rel(path)}: from os import {a.name}"
                    for a in node.names
                    if a.name in {"environ", "getenv"}
                )
    assert not bad, "only aegis/config.py may read os.environ:\n" + "\n".join(bad)


# ---- T5/T29: no JavaScript in the report viewer or the landing page ----------------------------
def test_report_and_landing_have_no_script() -> None:
    bad = []
    for base in (SRC / "report", ROOT / "landing"):
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if p.is_file() and p.suffix.lower() in {".py", ".html", ".j2", ".jinja", ".js", ".svg"}:
                if (
                    p.suffix.lower() == ".js"
                    or "<script" in p.read_text(encoding="utf-8", errors="ignore").lower()
                ):
                    bad.append(_rel(p))
    assert not bad, f"T5/T29: JavaScript is not allowed here: {bad}"


def test_banned_phrases_in_landing_and_extension() -> None:
    bad = []
    files = list((ROOT / "landing").rglob("*")) + [ROOT / "extension" / "README.md"]
    for f in files:
        if f.is_file():
            text = f.read_text(encoding="utf-8", errors="ignore").lower()
            bad.extend(f"{_rel(f)}: '{b}'" for b in BANNED if b in text)
    assert not bad, "R14 violated:\n" + "\n".join(bad)

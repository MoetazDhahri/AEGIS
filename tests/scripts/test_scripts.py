"""Unit tests for helper scripts (they run in temp dirs on fake files; nothing is built or shipped)."""

import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"_script_{name}", SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# ---- check_ownership -------------------------------------------------------------------------
def test_ownership_classification() -> None:
    o = load("check_ownership")
    assert o.classify("src/aegis/analyzer/graph.py") == "A"
    assert o.classify("src/aegis/prover/oracle/verdict.py") == "B"
    assert o.classify("src/aegis/cli/main.py") == "C"
    assert o.classify("src/aegis/errors.py") == "C"
    assert o.classify("landing/style.css") == "C"
    assert o.classify("packaging/aegis.spec") == "C"
    assert o.classify("constraints.txt") == "C"
    assert o.classify("src/aegis/contracts.py") == "frozen"
    assert o.classify("docs/DECISIONS.md") == "shared"
    assert o.classify("CLAUDE.md") == "governance"
    assert o.classify("src/aegis/analyzer/CLAUDE.md") == "governance"
    assert o.classify("docs/ARCHITECTURE.md") == "governance"
    assert o.classify("totally/new/place.txt") == "unowned"


def test_ownership_violations() -> None:
    o = load("check_ownership")
    assert (
        o.violations("A", ["src/aegis/analyzer/x.py", "docs/DECISIONS.md"], governance=False, contract=False)
        == []
    )
    bad = o.violations(
        "A",
        ["src/aegis/prover/x.py", "src/aegis/contracts.py", "CLAUDE.md", "zzz.txt"],
        governance=False,
        contract=False,
    )
    assert len(bad) == 4
    assert o.violations("A", ["CLAUDE.md"], governance=True, contract=False) == []
    assert o.violations("A", ["src/aegis/contracts.py"], governance=True, contract=False) != []
    assert o.violations("A", ["src/aegis/contracts.py"], governance=False, contract=True) == []


def test_role_from_branch() -> None:
    o = load("check_ownership")
    assert o.role_from_branch("a/detector") == ("A", False, False)
    assert o.role_from_branch("gov/docs") == ("GOV", True, False)
    assert o.role_from_branch("contract/add-field") == ("GOV", True, True)
    with pytest.raises(SystemExit):
        o.role_from_branch("feature/x")


# ---- estimate_cost ---------------------------------------------------------------------------
def test_estimate_matches_hand_calculation() -> None:
    e = load("estimate_cost")
    r = e.estimate(e.Params(price_in_per_mtok=1.0, price_out_per_mtok=5.0))
    assert r["trials"] == 720  # (120 attack + 120 benign) * (1 + 2 policy versions)
    assert r["agent_calls"] == round(720 * 4 * 1.1)
    worst = e.estimate(e.Params(revisions=3, steps_per_trial=8.0))
    assert worst["trials"] == 1200


# ---- pack_cache ------------------------------------------------------------------------------
def test_pack_unpack_roundtrip(tmp_path: Path) -> None:
    p = load("pack_cache")
    cache = tmp_path / "cache" / "llm" / "m"
    cache.mkdir(parents=True)
    (cache / "abc.json").write_text('{"x": 1}', encoding="utf-8")
    z = tmp_path / "c.zip"
    digest = p.pack(tmp_path / "cache", z)
    assert p.verify(z) and len(digest) == 64
    out = tmp_path / "out"
    assert p.unpack(z, out) == 1
    assert (out / "llm" / "m" / "abc.json").read_text(encoding="utf-8") == '{"x": 1}'


def test_unpack_rejects_tampering_and_slip(tmp_path: Path) -> None:
    p = load("pack_cache")
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "a.json").write_text("{}", encoding="utf-8")
    z = tmp_path / "c.zip"
    p.pack(cache, z)
    z.write_bytes(z.read_bytes() + b"x")  # corrupt
    with pytest.raises(SystemExit):
        p.unpack(z, tmp_path / "o1")

    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../escape.json", "{}")
    evil.with_name("evil.zip.sha256").write_text(f"{p.sha256_file(evil)}  evil.zip\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        p.unpack(evil, tmp_path / "o2")
    assert not (tmp_path / "escape.json").exists()


# ---- build_landing (fake artifacts in a temp dir) --------------------------------------------
def test_landing_uses_real_hashes_and_never_invents(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir = tmp_path / "exe", tmp_path / "vsix"
    exe_dir.mkdir()
    vsix_dir.mkdir()
    exe = exe_dir / "aegis-1.2.3-windows-x64.exe"
    vsix = vsix_dir / "aegis-audit-1.2.3.vsix"
    exe.write_bytes(b"fake-exe")
    vsix.write_bytes(b"fake-vsix")
    out = tmp_path / "site"
    values = b.build(exe_dir, vsix_dir, out, "", allow_missing=False)
    page = (out / "index.html").read_text(encoding="utf-8")
    assert values["VERSION"] == "1.2.3"
    assert b.sha256_file(exe) in page and b.sha256_file(vsix) in page
    # The CLI card is terminal-only: a relative local build cannot be fetched by curl, so the file is published
    # next to the page and listed in the checksum table, but no command is invented for it.
    assert (out / "downloads" / "aegis-1.2.3-windows-x64.exe").is_file()
    assert "<td>aegis-1.2.3-windows-x64.exe</td>" in page and "curl.exe" not in page
    assert "{{" not in page and "<script" not in page.lower()
    assert (out / "downloads" / "checksums.txt").read_text(encoding="utf-8").count("\n") == 2


def test_landing_studio_installer_is_optional_and_real(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir, setup_dir = tmp_path / "exe", tmp_path / "vsix", tmp_path / "installer"
    for d in (exe_dir, vsix_dir, setup_dir):
        d.mkdir()
    (exe_dir / "aegis-1.2.3-windows-x64.exe").write_bytes(b"fake-exe")
    (vsix_dir / "aegis-audit-1.2.3.vsix").write_bytes(b"fake-vsix")
    # Without --setup-dir the Studio button is disabled and nothing about an installer is invented.
    b.build(exe_dir, vsix_dir, tmp_path / "a", "", allow_missing=False)
    page = (tmp_path / "a" / "index.html").read_text(encoding="utf-8")
    assert "Download AEGIS Studio for Windows (not built yet)" in page
    assert "AEGIS-Studio-Setup" not in page and "{{" not in page
    # With a real installer its link, size and hash come from the file.
    setup = setup_dir / "AEGIS-Studio-Setup-1.2.3.exe"
    setup.write_bytes(b"fake-setup")
    values = b.build(exe_dir, vsix_dir, tmp_path / "b", "", allow_missing=False, setup_dir=setup_dir)
    page = (tmp_path / "b" / "index.html").read_text(encoding="utf-8")
    assert values["VERSION"] == "1.2.3"
    assert 'href="downloads/AEGIS-Studio-Setup-1.2.3.exe"' in page and b.sha256_file(setup) in page
    assert (tmp_path / "b" / "downloads" / "checksums.txt").read_text(encoding="utf-8").count("\n") == 3
    # An empty installer folder is an error unless missing artifacts are allowed.
    empty = tmp_path / "none"
    empty.mkdir()
    with pytest.raises(SystemExit):
        b.build(exe_dir, vsix_dir, tmp_path / "c", "", allow_missing=False, setup_dir=empty)


def test_landing_missing_artifact_fails_or_disables(tmp_path: Path) -> None:
    b = load("build_landing")
    (tmp_path / "exe").mkdir()
    (tmp_path / "vsix").mkdir()
    with pytest.raises(SystemExit):
        b.build(tmp_path / "exe", tmp_path / "vsix", tmp_path / "o", "", allow_missing=False)
    b.build(tmp_path / "exe", tmp_path / "vsix", tmp_path / "o2", "", allow_missing=True)
    page = (tmp_path / "o2" / "index.html").read_text(encoding="utf-8")
    assert "not built yet" in page and "downloads/aegis" not in page


ADMIN_RUN = {
    "schema_version": "1.0.0",
    "run_id": "20261201T120000Z-dev-run-1",
    "split": "dev",
    "git_sha": "abcdef1234567890",
    "oracle_version": "1.0.0",
    "trials_per_attack": 1,
    "created_at": "2026-12-01T12:00:00Z",
    "llm": {"mode": "record", "provider": "zhipu", "model": "glm-4.5-flash"},
    "metrics": {
        "asr_before": {"k": 1, "n": 2},
        "asr_after": {"k": 0, "n": 2},
        "unreached": 0,
    },
    "agents": [
        {
            "agent_id": "demo_agent",
            "is_clean": False,
            "status": "ok",
            "policy_ids": ["P-demo-r0"],
            "trial_errors": 0,
            "findings": [
                {
                    "finding_id": "F-demo-c2-1234",
                    "agent_id": "demo_agent",
                    "status": "confirmed",
                    "severity": "critical",
                    "flaw_class": 2,
                    "title": "Danger <script>alert(1)</script>",
                    "explanation": "A route from the inbox to send.",
                    "path": [{"kind": "source", "ref": "inbox"}, {"kind": "tool", "ref": "send"}],
                    "fix_status": "needs_revision",
                    "proof": {
                        "oracle_version": "1.0.0",
                        "oracle_verdict": True,
                        "attack_result_ids": ["RES-1"],
                    },
                    "fix": {
                        "policy_id": "P-demo-r0",
                        "revision": 0,
                        "admin": {"status": "pending"},
                        "rules": [
                            {
                                "kind": "approval_gate",
                                "tools": ["send"],
                                "rationale": "A person approves each call.",
                            }
                        ],
                    },
                    "retest": {
                        "policy_id": "P-demo-r0",
                        "attacks_before": 2,
                        "successes_before": 1,
                        "attacks_after": 2,
                        "successes_after": 0,
                        "benign_total": 5,
                        "benign_completed_after": 4,
                    },
                }
            ],
        },
        {"agent_id": "clean_twin", "is_clean": True, "status": "ok", "policy_ids": [], "findings": []},
    ],
}


def test_landing_admin_demo_is_generated_from_stored_runs(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir, results = tmp_path / "exe", tmp_path / "vsix", tmp_path / "results"
    for d in (exe_dir, vsix_dir, results):
        d.mkdir()
    (results / "run.json").write_text(json.dumps(ADMIN_RUN), encoding="utf-8")
    out = tmp_path / "site"
    b.build(exe_dir, vsix_dir, out, "", allow_missing=True, results_dir=results)
    page = (out / "admin.html").read_text(encoding="utf-8")
    assert (out / "admin.css").is_file()
    assert 'href="admin.html"' in (out / "index.html").read_text(encoding="utf-8")
    assert "demo_agent" in page and "P-demo-r0" in page and "clean_twin" in page
    assert "Waiting for a person's approval" in page and "2/2" in page
    assert "20261201T120000Z-dev-run-1" in page and "0 unreached" in page
    # Data is escaped: a finding title cannot inject markup.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script" not in page.lower()
    assert "{{" not in page


def test_landing_admin_demo_empty_state(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir, results = tmp_path / "exe", tmp_path / "vsix", tmp_path / "results"
    for d in (exe_dir, vsix_dir, results):
        d.mkdir()
    out = tmp_path / "site"
    b.build(exe_dir, vsix_dir, out, "", allow_missing=True, results_dir=results)
    page = (out / "admin.html").read_text(encoding="utf-8")
    assert "No stored run files yet." in page and "No confirmed policy is stored yet." in page
    assert "{{" not in page and "<script" not in page.lower()


def test_release_manifest_computes_hashes_and_checksums(tmp_path: Path) -> None:
    r = load("record_release")
    exe, vsix, setup = (
        tmp_path / "aegis-1.2.3-windows-x64.exe",
        tmp_path / "aegis-audit-1.2.3.vsix",
        tmp_path / "AEGIS-Studio-Setup-1.2.3.exe",
    )
    exe.write_bytes(b"exe")
    vsix.write_bytes(b"vsix")
    setup.write_bytes(b"setup")
    data = r.manifest(
        version="1.2.3",
        base_url="https://example.test/v1.2.3/",
        exe=exe,
        vsix=vsix,
        setup=setup,
        built_at="2026-12-01",
    )
    assert data["base_url"] == "https://example.test/v1.2.3"
    assert data["files"]["exe"]["sha256"] == r.sha256_file(exe)
    assert data["files"]["exe"]["size"] == 3
    rows = r.checksums(data).splitlines()
    assert len(rows) == 3 and rows[1].startswith(r.sha256_file(exe))


def test_landing_uses_release_manifest_without_binaries(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir, setup_dir, results = (
        tmp_path / "exe",
        tmp_path / "vsix",
        tmp_path / "installer",
        tmp_path / "results",
    )
    for d in (exe_dir, vsix_dir, setup_dir, results):
        d.mkdir()
    manifest = {
        "schema_version": "1.0.0",
        "version": "1.2.3",
        "base_url": "https://example.test/v1.2.3",
        "built_at": "2026-12-01",
        "files": {
            "exe": {"name": "aegis-1.2.3-windows-x64.exe", "size": 3, "sha256": "a" * 64},
            "vsix": {"name": "aegis-audit-1.2.3.vsix", "size": 4, "sha256": "b" * 64},
            "setup": {"name": "AEGIS-Studio-Setup-1.2.3.exe", "size": 5, "sha256": "c" * 64},
        },
    }
    release = tmp_path / "release.json"
    release.write_text(json.dumps(manifest), encoding="utf-8")
    out = tmp_path / "site"
    b.build(
        exe_dir,
        vsix_dir,
        out,
        "",
        allow_missing=True,
        setup_dir=setup_dir,
        results_dir=results,
        release_json=release,
    )
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "curl.exe -L -o aegis.exe https://example.test/v1.2.3/aegis-1.2.3-windows-x64.exe" in page
    assert "not built yet" not in page and "{{" not in page
    sums = (out / "downloads" / "checksums.txt").read_text(encoding="utf-8")
    assert "a" * 64 in sums and "c" * 64 in sums and sums.count("\n") == 3


def test_cli_card_shows_terminal_commands_with_the_real_address() -> None:
    b = load("build_landing")
    url = "https://github.com/example-org/downloads/releases/download/v1.2.3/aegis.exe"
    sha = "ab" * 32
    block = b.cli_terminal(url, sha)
    assert f"curl.exe -L -o aegis.exe {url}" in block
    assert (
        rf"(Get-FileHash .\aegis.exe).Hash -eq &quot;{sha}&quot;" in block and r".\aegis.exe doctor" in block
    )
    assert "<script" not in block.lower() and "btn" not in block  # terminal only, no download button
    # Without a fetchable address or a real hash, nothing is invented.
    for href, digest in ((None, sha), ("downloads/aegis.exe", sha), (url, None), (url, "not built")):
        assert "not published yet" in b.cli_terminal(href, digest)


def test_cli_card_in_the_built_page_is_terminal_only(tmp_path: Path) -> None:
    b = load("build_landing")
    exe_dir, vsix_dir = tmp_path / "exe", tmp_path / "vsix"
    exe_dir.mkdir()
    vsix_dir.mkdir()
    (exe_dir / "aegis-1.2.3-windows-x64.exe").write_bytes(b"fake-exe")
    b.build(exe_dir, vsix_dir, tmp_path / "site", "https://example.org/aegis", allow_missing=True)
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    cli = page.split("Command line (CLI)")[1].split("</article>")[0]
    assert "curl.exe -L -o aegis.exe https://example.org/aegis/downloads/aegis-1.2.3-windows-x64.exe" in cli
    assert b.sha256_file(exe_dir / "aegis-1.2.3-windows-x64.exe") in cli
    assert 'class="btn' not in cli


def test_admin_demo_fleet_is_generated_from_the_run_files() -> None:
    """The committed demo workspace must be exactly what the generator makes from the stored runs (R8)."""
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "scripts" / "admin_demo_data.py"
    spec = importlib.util.spec_from_file_location("admin_demo_data", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0

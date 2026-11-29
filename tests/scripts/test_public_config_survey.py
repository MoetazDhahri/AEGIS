"""public_config_survey.py on invented configs (offline): counts are right and no file text reaches the output."""

from __future__ import annotations

import json
from pathlib import Path

from tests.scripts.test_scripts import load

GOOD = {
    "mcpServers": {
        "pinned": {"command": "npx", "args": ["-y", "@example-org/pinned-mcp@1.2.3"]},
        "floating": {"command": "uvx", "args": ["example-floating-mcp"]},
        "latest": {"command": "npx", "args": ["@example-org/latest-mcp@latest"]},
        "hosted": {"url": "https://mcp.example.test/sse"},
        "boxed": {"command": "docker", "args": ["run", "-i", "--rm", "example/boxed-mcp"]},
        "careful": {"command": "node", "args": ["./server.js"], "autoApprove": ["read_file"]},
    }
}


def make_data(tmp_path: Path) -> Path:
    data = tmp_path / "data"
    data.mkdir()
    files = {
        "0000.txt": json.dumps(GOOD),
        "0001.txt": "{ this is not json",
        "0002.txt": json.dumps({"something": "else"}),
    }
    index = []
    for i, (name, text) in enumerate(files.items()):
        (data / name).write_text(text, encoding="utf-8")
        index.append(
            {"repository": f"example-org/repo{i}", "path": ".mcp.json", "blob_sha": f"{i:040x}", "file": name}
        )
    (data / "index.json").write_text(json.dumps({"queries": [], "files": index}), encoding="utf-8")
    return data


def test_counts_are_right(tmp_path: Path) -> None:
    s = load("public_config_survey")
    r = s.survey(make_data(tmp_path), "abc123")
    t, m = r["totals"], r["measures"]
    assert t["files"] == 3 and t["files_with_servers"] == 1 and t["files_not_valid_json_or_no_servers"] == 2
    assert t["servers"] == 6
    assert (m["servers_launched_by_package"]["k"], m["servers_launched_by_package"]["n"]) == (3, 6)
    assert (m["package_servers_unpinned"]["k"], m["package_servers_unpinned"]["n"]) == (
        2,
        3,
    )  # '@latest' is not pinned
    assert (
        m["npx_bunx_servers_with_auto_install_flag"]["k"],
        m["npx_bunx_servers_with_auto_install_flag"]["n"],
    ) == (1, 2)
    assert m["servers_remote"]["k"] == 1 and m["servers_run_as_docker_images_not_evaluated"]["k"] == 1
    assert m["servers_with_auto_approve_setting"]["k"] == 1
    assert (
        m["files_with_at_least_one_unpinned_package_server"]["k"],
        m["files_with_at_least_one_unpinned_package_server"]["n"],
    ) == (1, 1)


def test_the_real_class5_detector_agrees_and_nothing_is_confirmed(tmp_path: Path) -> None:
    s = load("public_config_survey")
    a = s.survey(make_data(tmp_path), "abc123")["analyzer_check"]
    assert a["files_loaded_into_the_analyzer"] == 1
    assert a["class5_findings"] == a["servers_unpinned_counted_directly"] == 2
    assert a["all_findings_are_suspected"] is True


def test_no_third_party_text_in_the_outputs(tmp_path: Path) -> None:
    s = load("public_config_survey")
    data = make_data(tmp_path)
    r = s.survey(data, "abc123")
    r.pop("_servers")
    text = json.dumps(r) + s.markdown(r)
    for secret in (
        "example-floating-mcp",
        "pinned-mcp",
        "boxed-mcp",
        "server.js",
        "mcp.example.test",
        "autoApprove",
    ):
        assert secret not in text, secret
    assert "No attack was run" in text and "example-org/repo0" in text  # sources are listed, contents are not


def test_manual_review_is_carried_into_the_report(tmp_path: Path) -> None:
    s = load("public_config_survey")
    data = make_data(tmp_path)
    review = {
        "method": "Read by hand.",
        "reviewed": 4,
        "agree": 3,
        "notes": ["one edge case"],
        "blind_spots": ["docker tags"],
    }
    (data / "manual-review.json").write_text(json.dumps(review), encoding="utf-8")
    r = s.survey(data, "abc123")
    r.pop("_servers")
    md = s.markdown(r)
    assert "Reviewed: 4. Same verdict: 3. Different: 1." in md and "docker tags" in md
    assert "Checking the parser by hand" not in s.markdown({**r, "manual_review": None})


def test_launcher_names_are_normalised() -> None:
    s = load("public_config_survey")
    assert s.launcher_of({"command": "C:\\Tools\\npx.cmd"}) == "npx"
    assert s.launcher_of({"command": "/usr/bin/uvx"}) == "uvx"
    assert s.launcher_of({"url": "https://mcp.example.test"}) == "remote"
    assert s.launcher_of({}) == "unknown"

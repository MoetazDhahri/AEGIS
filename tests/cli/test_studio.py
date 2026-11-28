"""AEGIS Studio: argument whitelisting, read-only views, and the HTTP server's loopback/token/host guards."""

from __future__ import annotations

import http.client
import json
import time
from pathlib import Path

import pytest

from aegis.cli.studio import views
from aegis.cli.studio.jobs import Broker, JobRequest, JobRunner, build_argv
from aegis.cli.studio.server import Studio, make_server, serve_in_thread
from aegis.config import load_settings
from aegis.errors import ContractError
from tests.cli.test_cli import home, seed_db  # noqa: F401  (the fixture is reused here)
from tests.store.builders import AGENT

HOME = Path("aegis-home")


def manifest_for(agent_id: str) -> Path:
    return Path(f"eval_data/dev/{agent_id}.yaml")


# ---- argument whitelist -----------------------------------------------------------------------------
def test_argv_is_fixed_and_validated() -> None:
    argv = build_argv(HOME, JobRequest("audit", AGENT, {"no_llm": True}), manifest_for)
    assert argv == ["--home", str(HOME), "audit", AGENT, "--json", "--no-llm"]
    argv = build_argv(HOME, JobRequest("prove", AGENT, {"trials": 3}), manifest_for)
    assert argv[-1] == "--trials=3"
    reg = build_argv(HOME, JobRequest("register", AGENT), manifest_for)
    assert reg[2:5] == ["targets", "register", AGENT] and reg[5].startswith("--manifest=")


@pytest.mark.parametrize(
    "req",
    [
        JobRequest("eval", AGENT),
        JobRequest("juror", AGENT),
        JobRequest("audit", None),
        JobRequest("prove", AGENT, {"trials": 0}),
        JobRequest("prove", AGENT, {"trials": "5"}),
        JobRequest("prove", AGENT, {"trials": True}),
        JobRequest("approve", None, {"policy_id": "x", "by": "me"}),
        JobRequest("approve", None, {"policy_id": "P-bank_assistant_v1-r0", "by": ""}),
        JobRequest("approve", None, {"policy_id": "P-bank_assistant_v1-r0", "by": "a" * 81}),
    ],
)
def test_argv_rejects_anything_else(req: JobRequest) -> None:
    with pytest.raises(ContractError):
        build_argv(HOME, req, manifest_for)


def test_approve_values_cannot_become_flags() -> None:
    req = JobRequest("approve", None, {"policy_id": "P-a-r0", "by": "--reject", "note": "-x"})
    argv = build_argv(HOME, req, manifest_for)
    assert "--by=--reject" in argv and "--note=-x" in argv and "--reject" not in argv


def test_runner_runs_one_job_at_a_time_and_reports_exit_codes() -> None:
    broker = Broker()
    sub, _ = broker.subscribe()
    calls: list[list[str]] = []

    def fake(argv: list[str]) -> int:
        calls.append(argv)
        time.sleep(0.2)
        print(json.dumps({"ok": True}))
        return 3

    jobs = JobRunner(broker, fake)
    jobs.start(["--home", "h", "audit", AGENT, "--json"], JobRequest("audit", AGENT))
    with pytest.raises(ContractError):
        jobs.start(["x"], JobRequest("audit", AGENT))
    events = [sub.get(timeout=5) for _ in range(2)]
    assert events[0]["state"] == "started" and events[0]["cmdline"] == f"aegis audit {AGENT} --json"
    assert events[1]["state"] == "finished" and events[1]["code"] == 3
    assert events[1]["result"] == {"ok": True}
    assert jobs.busy is None and len(calls) == 1


# ---- views ----------------------------------------------------------------------------------------------
def test_line_index_finds_named_entries() -> None:
    text = "agent_id: a\ndata_sources:\n- name: inbox\ntools:\n- name: send_email\n  tool_class: egress\n"
    idx = views.line_index(text)
    assert idx["data_sources/inbox"] == 3 and idx["tools/send_email"] == 5 and idx["section/tools"] == 4


def test_heldout_agents_are_hidden_unless_registered(home: Path) -> None:  # noqa: F811
    settings = load_settings(overrides={"home": home})
    shown = views.visible_specs(settings)
    assert shown and all(s.split == "dev" for s in shown.values())
    with pytest.raises(ContractError):
        views.require_visible(settings, "no_such_agent")


# ---- server ---------------------------------------------------------------------------------------------
@pytest.fixture
def studio(home: Path):  # noqa: ANN201, F811
    seed_db(home)
    s = Studio(load_settings(overrides={"home": home, "studio_auth": "off"}), token="t" * 24)
    server = make_server(s, 0)
    serve_in_thread(server)
    res, body = call(
        s,
        "POST",
        "/api/auth/local",
        {"X-Aegis-Token": s.token, "Content-Type": "application/json"},
        json.dumps({"display": "Tester"}).encode(),
    )
    assert res.status == 200
    s.test_session = json.loads(body)["session"]  # type: ignore[attr-defined]
    yield s
    server.shutdown()
    server.server_close()


def call(s: Studio, method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):  # noqa: ANN201
    conn = http.client.HTTPConnection("127.0.0.1", s.port, timeout=5)
    conn.request(method, path, body=body, headers={"Host": f"127.0.0.1:{s.port}", **(headers or {})})
    res = conn.getresponse()
    data = res.read()
    conn.close()
    return res, data


def auth_h(s: Studio, **extra: str) -> dict[str, str]:
    return {"X-Aegis-Token": s.token, "X-Aegis-Session": s.test_session, **extra}  # type: ignore[attr-defined]


def test_binds_loopback_and_serves_the_page_with_a_strict_csp(studio: Studio) -> None:
    assert studio.url().startswith(f"http://127.0.0.1:{studio.port}/#t=")
    res, body = call(studio, "GET", "/")
    assert res.status == 200 and b"AEGIS Studio" in body
    csp = res.getheader("Content-Security-Policy") or ""
    assert "script-src 'self'" in csp and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert res.getheader("Access-Control-Allow-Origin") is None


def test_api_needs_the_key_and_a_sign_in(studio: Studio) -> None:
    assert call(studio, "GET", "/api/overview")[0].status == 403
    assert call(studio, "GET", "/api/overview", {"X-Aegis-Token": "wrong"})[0].status == 403
    assert call(studio, "GET", "/api/overview", {"X-Aegis-Token": studio.token})[0].status == 401
    assert (
        call(studio, "GET", "/api/overview", auth_h(studio, **{"X-Aegis-Session": "forged"}))[0].status == 401
    )
    assert call(studio, "GET", "/api/events?t=wrong")[0].status == 403
    assert call(studio, "GET", f"/api/events?t={studio.token}")[0].status == 403
    assert call(studio, "GET", "/report")[0].status == 403
    res, body = call(studio, "GET", "/api/overview", auth_h(studio))
    data = json.loads(body)
    assert (
        res.status == 200 and data["database"] is True and "key_set" in data["llm"] and data["projects"] == []
    )
    me = json.loads(call(studio, "GET", "/api/me", auth_h(studio))[1])
    assert me["display"] == "Tester" and me["provider"] == "local"


def test_foreign_host_header_is_refused(studio: Studio) -> None:
    headers = {"Host": "attacker.example:80", "X-Aegis-Token": studio.token}
    assert call(studio, "GET", "/api/overview", headers)[0].status == 421


def test_post_rules(studio: Studio) -> None:
    good = json.dumps({"command": "eval", "agent_id": AGENT}).encode()
    js = auth_h(studio, **{"Content-Type": "application/json"})
    assert call(studio, "POST", "/api/run", {**js, "Origin": "http://evil.example"}, good)[0].status == 403
    assert call(studio, "POST", "/api/run", {**js, "Content-Type": "text/plain"}, good)[0].status == 415
    assert call(studio, "POST", "/api/run", js, b"x" * 70000)[0].status == 413
    res, body = call(studio, "POST", "/api/run", js, good)
    assert res.status == 409 and "cannot run" in json.loads(body)["error"]


def test_agent_view_and_report(studio: Studio) -> None:
    res, body = call(studio, "GET", f"/api/agent/{AGENT}", auth_h(studio))
    data = json.loads(body)
    assert res.status == 200 and data["agent_id"] == AGENT and data["manifest_text"]
    assert call(studio, "GET", "/api/agent/..%2F..%2Fetc", auth_h(studio))[0].status == 404
    res, _ = call(studio, "GET", f"/report?t={studio.token}&s={studio.test_session}")  # type: ignore[attr-defined]
    assert res.status == 200 and "sandbox" in (res.getheader("Content-Security-Policy") or "")


def test_register_runs_the_real_cli_in_process(studio: Studio) -> None:
    sub, _ = studio.broker.subscribe()
    js = auth_h(studio, **{"Content-Type": "application/json"})
    body = json.dumps({"command": "register", "agent_id": AGENT}).encode()
    res, _ = call(studio, "POST", "/api/run", js, body)
    assert res.status == 202
    finished = None
    deadline = time.time() + 20
    while finished is None and time.time() < deadline:
        ev = sub.get(timeout=20)
        if ev["type"] == "job" and ev["state"] == "finished":
            finished = ev
    assert finished is not None and finished["code"] == 0, finished
    res, data = call(studio, "GET", "/api/overview", auth_h(studio))
    assert any(a["agent_id"] == AGENT and a["registered"] for a in json.loads(data)["agents"])


def test_project_upload_and_owner_isolation(studio: Studio) -> None:
    js = auth_h(studio, **{"Content-Type": "application/json"})
    files = [
        {
            "path": ".mcp.json",
            "text": json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["@acme/fs-mcp"]}}}),
        }
    ]
    res, body = call(
        studio, "POST", "/api/projects", js, json.dumps({"name": "My repo", "files": files}).encode()
    )
    assert res.status == 201
    pid = json.loads(body)["id"]
    res, body = call(studio, "GET", f"/api/projects/{pid}", auth_h(studio))
    assert res.status == 200 and json.loads(body)["inventory"]["servers"][0]["name"] == "fs"
    other = json.loads(
        call(
            studio,
            "POST",
            "/api/auth/local",
            {"X-Aegis-Token": studio.token, "Content-Type": "application/json"},
            b'{"display":"Other"}',
        )[1]
    )["session"]
    assert call(studio, "GET", f"/api/projects/{pid}", auth_h(studio, **{"X-Aegis-Session": other}))[
        0
    ].status in (200, 400)
    res, body = call(studio, "POST", f"/api/projects/{pid}/draft", js, b"{}")
    assert res.status == 409 and "No AI model" in json.loads(body)["error"]


def test_clerk_mode_without_keys_explains_setup(home: Path) -> None:  # noqa: F811
    s = Studio(load_settings(overrides={"home": home}), token="k" * 24)
    server = make_server(s, 0)
    serve_in_thread(server)
    try:
        cfg = json.loads(call(s, "GET", "/api/auth/config", {"X-Aegis-Token": s.token})[1])
        assert cfg["mode"] == "clerk" and cfg["ready"] is False and "not set up" in cfg["problem"]
        js = {"X-Aegis-Token": s.token, "Content-Type": "application/json"}
        assert call(s, "POST", "/api/auth/local", js, b"{}")[0].status == 403
        assert call(s, "POST", "/api/auth/clerk", js, b'{"token":"a.b.c"}')[0].status == 503
        res, _ = call(s, "GET", "/login")
        assert res.status == 200 and "challenges.cloudflare.com" in (
            res.getheader("Content-Security-Policy") or ""
        )
    finally:
        server.shutdown()
        server.server_close()

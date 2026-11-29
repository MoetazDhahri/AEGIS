"""AEGIS Admin: storage, server access rules, and the Studio -> Admin reporting flow end to end."""

from __future__ import annotations

import base64
import http.client
import json
import time
from pathlib import Path

import pytest

from aegis.cli.admin.db import MAX_REPORTS_KEPT, AdminDB
from aegis.cli.admin.server import Admin, fleet_findings, make_server, summarize
from aegis.cli.studio.projects import Projects
from aegis.cli.studio.sync import Link, normalize_url, reviews_payload
from aegis.config import load_settings
from aegis.errors import ContractError
from aegis.llm.fake import FakeLLM
from tests.cli.test_cli import home  # noqa: F401  (fixture reused)
from tests.cli.test_studio_projects import DRAFT, FILES, _pem, _token

HOST = "clever-otter-12.clerk.accounts.dev"
PK = "pk_test_" + base64.b64encode(f"{HOST}$".encode()).decode()
DEVICE = {
    "name": "LAPTOP-7",
    "owner": "Ada",
    "team": "Engineering",
    "site": "Tunis",
    "os": "Windows 11",
    "version": "0.1.0",
}


def test_db_enrollment_reports_and_revocation(tmp_path: Path) -> None:
    db = AdminDB(None, tmp_path / "admin.sqlite")
    token = db.create_token("Engineering", "user_admin", days=7, uses=1)
    device_id, key = db.enroll(token, DEVICE)
    assert db.device_for_key(key) == device_id and db.device_for_key("nope") is None
    with pytest.raises(ContractError):
        db.enroll(token, DEVICE)  # single-use token is spent
    with pytest.raises(ContractError):
        db.enroll("aegis_enroll_made_up", DEVICE)
    for i in range(MAX_REPORTS_KEPT + 5):
        db.save_report(device_id, {"reviews": [{"name": f"r{i}", "findings": []}]}, "0.1.0")
    assert db.latest_report(device_id)["reviews"][0]["name"] == f"r{MAX_REPORTS_KEPT + 4}"
    db.update_device(device_id, "LAPTOP-8", "Security", "Sfax")
    assert db.devices()[0]["site"] == "Sfax"
    db.revoke_device(device_id)
    assert db.device_for_key(key) is None
    assert db.list_tokens()[0]["uses_left"] == 0


def test_database_url_ignores_surrounding_whitespace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class FakePsycopg:
        @staticmethod
        def connect(url: str, autocommit: bool) -> None:
            seen.append(url)
            raise RuntimeError("stop after connect")

    monkeypatch.setitem(__import__("sys").modules, "psycopg", FakePsycopg)
    pasted = "postgresql://u@db.example.invalid/x?sslmode=require&channel_binding=require\n"
    with pytest.raises(RuntimeError, match="stop after connect"):
        AdminDB(pasted, tmp_path / "unused.sqlite")
    assert seen == [pasted.strip()]
    # Only whitespace means "not set": the local SQLite fallback is used.
    assert AdminDB("  \n", tmp_path / "a.sqlite").pg is False


def test_expired_token_is_refused(tmp_path: Path) -> None:
    db = AdminDB(None, tmp_path / "a.sqlite")
    token = db.create_token("x", "u", days=1, uses=5)
    db._sq.execute("UPDATE enroll_tokens SET expires_at = ?", ("2000-01-01T00:00:00Z",))  # noqa: SLF001
    with pytest.raises(ContractError, match="not valid"):
        db.enroll(token, DEVICE)


def test_summary_takes_worst_severity() -> None:
    report = {
        "reviews": [
            {
                "findings": [
                    {"severity": "medium", "status": "suspected"},
                    {"severity": "critical", "status": "confirmed"},
                ]
            }
        ]
    }
    assert summarize(report) == {"worst": "critical", "flagged": 2, "confirmed": 1, "reviews": 1}
    assert summarize(None)["worst"] == "none"


def test_fleet_findings_group_the_same_issue_across_machines(tmp_path: Path) -> None:
    db = AdminDB(None, tmp_path / "f.sqlite")
    token = db.create_token("x", "u", days=1, uses=5)
    leak = {
        "title": "Inbox can send records out",
        "flaw_class": 1,
        "explanation": "Outside text reaches send_email.",
    }
    pin = {"title": "Unpinned tool", "flaw_class": 9}
    ids = []
    for name, findings in (
        ("PC-1", [{**leak, "severity": "high", "status": "suspected"}]),
        ("PC-2", [{**leak, "severity": "critical", "status": "confirmed"}, {**pin, "severity": "low"}]),
        ("PC-3", [{**pin, "severity": "low"}]),
    ):
        device_id, _ = db.enroll(token, {**DEVICE, "name": name})
        db.save_report(device_id, {"reviews": [{"name": "Support bot", "findings": findings}]}, "0.1.0")
        ids.append(device_id)
    db.revoke_device(ids[2])  # removed machines no longer count
    groups = fleet_findings(db)
    assert [g["title"] for g in groups] == ["Inbox can send records out", "Unpinned tool"]
    top = groups[0]
    assert top["severity"] == "critical" and top["confirmed"] is True and top["flaw_class"] == 1
    assert sorted(m["name"] for m in top["machines"]) == ["PC-1", "PC-2"]
    assert [m["name"] for m in groups[1]["machines"]] == ["PC-2"]


def test_studio_url_rules() -> None:
    assert normalize_url("https://aegis.example.com/") == "https://aegis.example.com"
    assert normalize_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    for bad in ("http://aegis.example.com", "ftp://x.example.com", "https://x.example.com/path", "not a url"):
        with pytest.raises(ContractError):
            normalize_url(bad)


@pytest.fixture
def admin_server(home: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201, F811
    monkeypatch.setenv("AEGIS_CLERK_PUBLISHABLE_KEY", PK)
    monkeypatch.setenv("AEGIS_CLERK_JWT_KEY", _pem())
    settings = load_settings(overrides={"home": home, "admin_company": "Acme"})
    admin = Admin(settings, AdminDB(None, home / "admin.sqlite"))
    server = make_server(admin, "127.0.0.1", 0)
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield admin, server.server_address[1]
    server.shutdown()
    server.server_close()


def _call(port: int, method: str, path: str, body: dict | None = None, token: str | None = None):  # noqa: ANN202
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=headers)
    res = conn.getresponse()
    data = res.read()
    conn.close()
    return res.status, (json.loads(data) if data else None)


def _admin_token(port: int, role: str) -> str:
    now = int(time.time())
    return _token(
        {
            "sub": "user_admin1",
            "iss": f"https://{HOST}",
            "azp": f"http://127.0.0.1:{port}",
            "exp": now + 60,
            "nbf": now - 5,
            "o": {"id": "org_1", "rol": role},
        }
    )


def test_admin_access_rules(admin_server) -> None:  # noqa: ANN001
    admin, port = admin_server
    assert _call(port, "GET", "/healthz")[0] == 200
    status, cfg = _call(port, "GET", "/api/admin/config")
    assert cfg["ready"] is True and cfg["company"] == "Acme" and cfg["frontend_api"] == HOST
    assert _call(port, "GET", "/api/admin/overview")[0] == 401
    assert _call(port, "GET", "/api/admin/overview", token=_admin_token(port, "member"))[0] == 401
    assert _call(port, "GET", "/api/admin/overview", token=_admin_token(port, "admin"))[0] == 200
    assert _call(port, "GET", "/api/admin/findings", token=_admin_token(port, "member"))[0] == 401
    status, body = _call(port, "GET", "/api/admin/findings", token=_admin_token(port, "admin"))
    assert status == 200 and body == {"findings": []}
    assert _call(port, "POST", "/api/v1/report", {"reviews": []}, token="aegis_device_forged")[0] == 401  # noqa: S106 - a made-up key


def test_studio_reports_reach_the_admin_map(admin_server, home: Path) -> None:  # noqa: ANN001, F811
    admin, port = admin_server
    admin_tok = _admin_token(port, "admin")
    status, created = _call(
        port, "POST", "/api/admin/tokens", {"label": "Eng", "days": 7, "uses": 5}, token=admin_tok
    )
    assert status == 201
    projects = Projects(home)
    data = projects.create("Inbox mailer", FILES, {"user_id": "u_1", "display": "Ada"})
    drafted = projects.draft(data["id"], "u_1", FakeLLM(default=json.dumps(DRAFT)))
    projects.confirm(data["id"], "u_1", drafted["draft"])

    link = Link(home)
    st = link.connect(f"http://127.0.0.1:{port}", created["token"], "Ada", "LAPTOP-7", "Engineering", "Tunis")
    assert st["connected"] and st["company"] == "Acme"
    link.push(reviews_payload(home / "projects"))
    assert link.status()["last_sync"] and link.status()["last_error"] is None
    sent = json.dumps(reviews_payload(home / "projects"))
    assert "Z" * 24 not in sent  # the secret in the sample script was masked before it could leave

    status, overview = _call(port, "GET", "/api/admin/overview", token=admin_tok)
    assert status == 200
    site = overview["topology"][0]
    assert site["site"] == "Tunis" and site["teams"][0]["team"] == "Engineering"
    device = site["teams"][0]["devices"][0]
    assert device["name"] == "LAPTOP-7" and device["summary"]["worst"] in {"critical", "high"}
    status, detail = _call(port, "GET", f"/api/admin/devices/{device['id']}", token=admin_tok)
    assert status == 200 and detail["report"]["reviews"][0]["name"] == "Inbox mailer"
    assert any(f["flaw_class"] == 1 for f in detail["report"]["reviews"][0]["findings"])


# ---- read-only jury access ------------------------------------------------------------------------------
JURY_CODE = "test-jury-code-0123"  # synthetic test value, not a deployed code


@pytest.fixture
def jury_server(home: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201, F811
    monkeypatch.setenv("AEGIS_ADMIN_JURY_CODE", JURY_CODE)
    settings = load_settings(overrides={"home": home, "admin_company": "Acme"})
    admin = Admin(settings, AdminDB(None, home / "jury.sqlite"))
    server = make_server(admin, "127.0.0.1", 0)
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield admin, server.server_address[1]
    server.shutdown()
    server.server_close()


def test_jury_code_gives_a_read_only_session(jury_server) -> None:  # noqa: ANN001
    admin, port = jury_server
    status, cfg = _call(port, "GET", "/api/admin/config")
    assert status == 200 and cfg["jury"] is True and cfg["ready"] is False  # works even without Clerk
    assert _call(port, "POST", "/api/admin/jury", {"code": "wrong-code-xxxxxx"})[0] == 401
    status, body = _call(port, "POST", "/api/admin/jury", {"code": JURY_CODE})
    assert status == 200 and body["token"].startswith("jury.") and body["expires_in"] == 8 * 3600
    token = body["token"]
    for path in ("/api/admin/overview", "/api/admin/findings", "/api/admin/tokens"):
        assert _call(port, "GET", path, token=token)[0] == 200
    for path, payload in (
        ("/api/admin/tokens", {"label": "x", "days": 1, "uses": 1}),
        ("/api/admin/devices/abc/update", {"name": "n", "team": "t", "site": "s"}),
        ("/api/admin/devices/abc/revoke", {}),
        ("/api/admin/tokens/abc/revoke", {}),
    ):
        status, err = _call(port, "POST", path, payload, token=token)
        assert status == 403 and "read-only" in err["error"]
    assert admin.db.list_tokens() == []  # nothing was created
    # A forged or expired session is refused.
    forged = "jury.9999999999.forged"
    assert _call(port, "GET", "/api/admin/overview", token=forged)[0] == 401
    expired = f"jury.1.{admin._jury_sig(1)}"  # noqa: SLF001
    assert _call(port, "GET", "/api/admin/overview", token=expired)[0] == 401


def test_jury_access_is_off_without_a_strong_code(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setenv("AEGIS_ADMIN_JURY_CODE", "short")
    admin = Admin(load_settings(overrides={"home": home}), AdminDB(None, home / "j2.sqlite"))
    assert admin.jury_code is None and admin.jury_login("short") is None
    assert admin.jury_claims("jury.9999999999.x") is None


def test_jury_attempts_are_rate_limited(jury_server) -> None:  # noqa: ANN001
    _, port = jury_server
    codes = [_call(port, "POST", "/api/admin/jury", {"code": "nope-nope-nope"})[0] for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[-1] == 429


# ---- synthetic demo workspace ---------------------------------------------------------------------------
def test_demo_seed_is_added_once_and_matches_the_run_files(tmp_path: Path) -> None:
    from aegis.cli.admin import demo

    db = AdminDB(None, tmp_path / "demo.sqlite")
    assert demo.seed(db, "0.1.0") == 12
    assert demo.seed(db, "0.1.0") == 0  # a restart does not add them again
    devices = db.devices()
    assert len(devices) == 12 and all(d["id"].startswith("demo_") for d in devices)
    assert len({d["site"] for d in devices}) == 3
    proven = [
        f
        for d in devices
        for r in (db.latest_report(d["id"]) or {})["reviews"]
        for f in r["findings"]
        if f["status"] == "confirmed"
    ]
    assert len(proven) == 7  # exactly the oracle-confirmed findings of the two stored runs (R1, R8)
    # Demo machines can never report: their keys were never shown to anyone.
    assert all(db.device_for_key(f"aegis_device_{d['id']}") is None for d in devices)


def test_jury_sees_only_the_demo_workspace(jury_server) -> None:  # noqa: ANN001
    from aegis.cli.admin import demo

    admin, port = jury_server
    token = admin.db.create_token("Real team", "user_admin", 7, 5)
    real_id, _key = admin.db.enroll(token, DEVICE)
    demo.seed(admin.db, "0.1.0")
    jury = _call(port, "POST", "/api/admin/jury", {"code": JURY_CODE})[1]["token"]
    status, overview = _call(port, "GET", "/api/admin/overview", token=jury)
    assert status == 200 and len(overview["devices"]) == 12
    assert all(d["id"].startswith("demo_") for d in overview["devices"])
    assert real_id not in json.dumps(overview) and "Ada" not in json.dumps(overview)
    findings = _call(port, "GET", "/api/admin/findings", token=jury)[1]["findings"]
    assert findings and all(m["id"].startswith("demo_") for g in findings for m in g["machines"])
    assert _call(port, "GET", "/api/admin/tokens", token=jury)[1]["tokens"] == []
    assert _call(port, "GET", f"/api/admin/devices/{real_id}", token=jury)[0] == 404
    status, detail = _call(port, "GET", "/api/admin/devices/demo_04", token=jury)
    assert status == 200 and detail["summary"]["confirmed"] >= 1
    assert len(admin.db.devices()) == 13  # real admins still see everything

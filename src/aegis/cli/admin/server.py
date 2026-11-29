"""AEGIS Admin HTTP server (company-hosted). Stdlib http.server behind the platform's HTTPS proxy.

Who may call what:
- Employee machines: POST /api/v1/enroll with a one-time enrollment token (issued by an admin), then
  POST /api/v1/report with the device key they received. Keys are stored as SHA-256 digests only.
- Admins: every /api/admin/* call carries a Clerk session token, verified locally against the company's Clerk
  public key (no call to Clerk from the server). Access needs the organization admin role, or a user id listed
  in AEGIS_ADMIN_USER_IDS.
- Jury (optional, read-only): POST /api/admin/jury with the access code from AEGIS_ADMIN_JURY_CODE returns a
  signed 8-hour session. It can read every dashboard page and change nothing: all admin writes answer 403.
  It sees only the synthetic demo machines (ids ``demo_``, see demo.py) and no enrollment tokens, because the
  jury code may be published.
  Attempts are rate-limited per IP and the code is compared in constant time. The signing key lives in memory, so
  a restart ends every jury session.
- The dashboard page builds its DOM with textContent only; only Clerk's own script host is allowed by its CSP.
- No CORS headers: other sites cannot read responses. Bodies are size-capped; calls are rate-limited per IP.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import defaultdict, deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aegis import __version__
from aegis.cli.admin.db import AdminDB
from aegis.cli.admin.demo import is_demo
from aegis.cli.studio import auth
from aegis.config import Settings
from aegis.errors import AegisError, ConfigError, ContractError

STATIC = Path(__file__).with_name("static")
STUDIO_STATIC = Path(__file__).resolve().parent.parent / "studio" / "static"
FILES = {
    "/": (STATIC / "admin.html", "text/html; charset=utf-8"),
    "/static/admin.js": (STATIC / "admin.js", "text/javascript; charset=utf-8"),
    "/static/admin.css": (STATIC / "admin.css", "text/css; charset=utf-8"),
    "/static/studio.css": (STUDIO_STATIC / "studio.css", "text/css; charset=utf-8"),
    "/static/favicon.svg": (STUDIO_STATIC / "favicon.svg", "image/svg+xml"),
}
MAX_REPORT = 4 * 1024 * 1024
MAX_SMALL = 32 * 1024
JURY_MIN_CODE = 12  # a shorter jury code switches jury access off rather than accepting a weak one
JURY_SESSION_SECONDS = 8 * 3600
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def page_csp(fapi: str | None) -> str:
    clerk = f" https://{fapi}" if fapi else ""
    return (
        f"default-src 'none'; script-src 'self'{clerk} https://challenges.cloudflare.com https://*.protect.clerk.com; "
        f"connect-src 'self'{clerk} https://*.protect.clerk.com:*; img-src 'self' https://img.clerk.com data:; style-src 'self' 'unsafe-inline'; "
        "frame-src https://challenges.cloudflare.com; worker-src 'self' blob:; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )


def _clean(value: Any, limit: int, fallback: str = "") -> str:
    text = "".join(ch for ch in str(value if value is not None else "") if ch >= " ").strip()
    return text[:limit] or fallback


def summarize(report: dict[str, Any] | None) -> dict[str, Any]:
    """Worst severity and counts across a device's latest report (for the map and the list)."""
    worst, flagged, confirmed, reviews = 0, 0, 0, 0
    for review in (report or {}).get("reviews", []) or []:
        reviews += 1
        for f in review.get("findings", []) or []:
            flagged += 1
            confirmed += 1 if f.get("status") == "confirmed" else 0
            worst = max(worst, SEVERITY_RANK.get(str(f.get("severity")), 0))
    names = {v: k for k, v in SEVERITY_RANK.items()}
    return {"worst": names.get(worst, "none"), "flagged": flagged, "confirmed": confirmed, "reviews": reviews}


def visible_devices(db: AdminDB, claims: dict[str, Any]) -> list[dict[str, Any]]:
    """Jury sessions see only the synthetic demo machines: the jury code is public, real machines are not."""
    devices = db.devices()
    return [d for d in devices if is_demo(d["id"])] if claims.get("jury") else devices


def fleet_findings(db: AdminDB, claims: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The same issue across machines: findings from every active machine's latest report, grouped by title
    and flaw class, most severe and most widespread first."""
    groups: dict[tuple[str, int], dict[str, Any]] = {}
    for d in visible_devices(db, claims or {}):
        if d["revoked"]:
            continue
        for review in (db.latest_report(d["id"]) or {}).get("reviews", []) or []:
            for f in review.get("findings", []) or []:
                title = _clean(f.get("title"), 300, "Untitled finding")
                cls = int(f.get("flaw_class") or 0) if str(f.get("flaw_class") or "0").isdigit() else 0
                g = groups.setdefault(
                    (title, cls),
                    {
                        "title": title,
                        "flaw_class": cls,
                        "severity": "low",
                        "confirmed": False,
                        "explanation": _clean(f.get("explanation"), 2000),
                        "machines": [],
                    },
                )
                if SEVERITY_RANK.get(str(f.get("severity")), 0) > SEVERITY_RANK.get(g["severity"], 0):
                    g["severity"] = str(f.get("severity"))
                g["confirmed"] = g["confirmed"] or f.get("status") == "confirmed"
                if all(m["id"] != d["id"] for m in g["machines"]):
                    g["machines"].append(
                        {"id": d["id"], "name": d["name"], "review": _clean(review.get("name"), 120)}
                    )
    return sorted(
        groups.values(), key=lambda g: (-SEVERITY_RANK.get(g["severity"], 0), -len(g["machines"]), g["title"])
    )


class RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


class Admin:
    def __init__(self, settings: Settings, db: AdminDB) -> None:
        self.settings = settings
        self.db = db
        self.limits = {
            "enroll": RateLimiter(20),
            "report": RateLimiter(120),
            "admin": RateLimiter(600),
            "jury": RateLimiter(10),
        }
        code = settings.admin_jury_code.get_secret_value() if settings.admin_jury_code else ""
        self.jury_code: str | None = code if len(code) >= JURY_MIN_CODE else None
        self._jury_key = secrets.token_bytes(32)
        self.fapi: str | None = None
        self.key: tuple[int, int] | None = None
        self.problem: str | None = None
        try:
            if not settings.clerk_publishable_key or not settings.clerk_jwt_key:
                raise ConfigError("Clerk is not configured on this server.")
            self.fapi = auth.frontend_api(settings.clerk_publishable_key)
            self.key = auth.parse_rsa_public_key(settings.clerk_jwt_key)
        except ConfigError as exc:
            self.problem = exc.message
        self.admin_ids = {u.strip() for u in settings.admin_user_ids.split(",") if u.strip()}

    # ---- read-only jury sessions ----------------------------------------------------------------------
    def _jury_sig(self, expires: int) -> str:
        return hmac.new(self._jury_key, f"jury.{expires}".encode(), hashlib.sha256).hexdigest()

    def jury_login(self, code: str) -> str | None:
        """A signed session token when the code matches, else None (compared in constant time)."""
        if self.jury_code is None or not hmac.compare_digest(code.encode(), self.jury_code.encode()):
            return None
        expires = int(time.time()) + JURY_SESSION_SECONDS
        return f"jury.{expires}.{self._jury_sig(expires)}"

    def jury_claims(self, token: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if self.jury_code is None or len(parts) != 3 or parts[0] != "jury" or not parts[1].isdigit():
            return None
        expires = int(parts[1])
        if expires < time.time() or not hmac.compare_digest(parts[2], self._jury_sig(expires)):
            return None
        return {"sub": "jury", "jury": True, "exp": expires}

    def admin_claims(self, token: str, origin: str) -> dict[str, Any]:
        if token.startswith("jury."):
            jury = self.jury_claims(token)
            if jury is None:
                raise auth.AuthError("Your jury session has ended. Enter the access code again.")
            return jury
        if self.key is None or self.fapi is None:
            raise auth.AuthError(self.problem or "Sign-in is not configured.")
        origins = {origin}
        if self.settings.admin_public_url:
            origins.add(self.settings.admin_public_url.rstrip("/"))
        claims = auth.verify_clerk_token(token, key=self.key, issuer_host=self.fapi, origins=origins)
        raw_org = claims.get("o")
        org: dict[str, Any] = raw_org if isinstance(raw_org, dict) else {}
        role = str(org.get("rol") or claims.get("org_role") or "")
        if role not in {"admin", "org:admin"} and claims["sub"] not in self.admin_ids:
            raise auth.AuthError("This account is not an administrator of this workspace.")
        return claims


def _handler(admin: Admin) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "AEGIS-Admin"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - no access log of keys
            return

        def _send(self, status: int, body: bytes, ctype: str, csp: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", csp or "default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, data: Any) -> None:
            self._send(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")

        def _error(self, status: int, message: str, hint: str | None = None) -> None:
            # An early answer may leave the request body unread. Drain a moderate body so the client can finish
            # sending and read the answer, then never reuse the connection (leftover bytes would be parsed as a
            # second request).
            if self.command == "POST" and not getattr(self, "_body_read", False):
                try:
                    pending = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    pending = 0
                if 0 < pending <= 1024 * 1024:
                    self.rfile.read(pending)
            self.close_connection = True
            self._json(status, {"error": message, "hint": hint})

        def _consume(self, length: int) -> bytes:
            self._body_read = True
            return self.rfile.read(length)

        def _ip(self) -> str:
            fwd = self.headers.get("X-Forwarded-For", "")
            return fwd.split(",")[0].strip() or self.client_address[0]

        def _origin(self) -> str:
            host = self.headers.get("Host", "")
            scheme = "http" if host.split(":")[0] in {"localhost", "127.0.0.1"} else "https"
            return f"{scheme}://{host}"

        def _body(self, limit: int) -> dict[str, Any] | None:
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Send JSON.")
                return None
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= limit:
                self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body missing or too large.")
                return None
            try:
                data = json.loads(self._consume(length))
            except ValueError:
                data = None
            if not isinstance(data, dict):
                self._error(HTTPStatus.BAD_REQUEST, "That request is not valid JSON.")
                return None
            return data

        def _bearer(self) -> str:
            value = self.headers.get("Authorization", "")
            return value[7:].strip() if value.startswith("Bearer ") else ""

        def _require_admin(self) -> dict[str, Any] | None:
            if not admin.limits["admin"].allow(self._ip()):
                self._error(HTTPStatus.TOO_MANY_REQUESTS, "Too many requests.")
                return None
            try:
                return admin.admin_claims(self._bearer(), self._origin())
            except auth.AuthError as exc:
                self._error(HTTPStatus.UNAUTHORIZED, exc.message)
                return None

        # ---- GET -----------------------------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path in FILES:
                file, ctype = FILES[path]
                self._send(
                    HTTPStatus.OK, file.read_bytes(), ctype, page_csp(admin.fapi) if path == "/" else None
                )
                return
            if path == "/healthz":
                self._json(HTTPStatus.OK, {"ok": True, "version": __version__})
                return
            if path == "/api/admin/config":
                self._json(
                    HTTPStatus.OK,
                    {
                        "company": admin.settings.admin_company,
                        "ready": admin.problem is None,
                        "problem": admin.problem,
                        "publishable_key": admin.settings.clerk_publishable_key if admin.fapi else None,
                        "frontend_api": admin.fapi,
                        "jury": admin.jury_code is not None,
                        "version": __version__,
                    },
                )
                return
            if not path.startswith("/api/admin/"):
                self._error(HTTPStatus.NOT_FOUND, "Not found.")
                return
            claims = self._require_admin()
            if claims is None:
                return
            segs = [s for s in path.split("/") if s][2:]
            try:
                if segs == ["overview"]:
                    self._json(HTTPStatus.OK, self._overview(claims))
                elif segs == ["findings"]:
                    self._json(HTTPStatus.OK, {"findings": fleet_findings(admin.db, claims)})
                elif segs == ["tokens"]:
                    tokens = [] if claims.get("jury") else admin.db.list_tokens()
                    self._json(HTTPStatus.OK, {"tokens": tokens})
                elif len(segs) == 2 and segs[0] == "devices":
                    devices = visible_devices(admin.db, claims)
                    device = next((d for d in devices if d["id"] == segs[1]), None)
                    if device is None:
                        self._error(HTTPStatus.NOT_FOUND, "No such machine.")
                        return
                    report = admin.db.latest_report(device["id"])
                    self._json(
                        HTTPStatus.OK, {"device": device, "report": report, "summary": summarize(report)}
                    )
                else:
                    self._error(HTTPStatus.NOT_FOUND, "Not found.")
            except AegisError as exc:
                self._error(HTTPStatus.BAD_REQUEST, exc.message, exc.hint)

        def _overview(self, claims: dict[str, Any]) -> dict[str, Any]:
            devices = []
            for d in visible_devices(admin.db, claims):
                devices.append(d | {"summary": summarize(admin.db.latest_report(d["id"]))})
            sites: dict[str, dict[str, list[dict[str, Any]]]] = {}
            for d in devices:
                if not d["revoked"]:
                    sites.setdefault(d["site"], {}).setdefault(d["team"], []).append(d)
            topology = [
                {"site": s, "teams": [{"team": t, "devices": ds} for t, ds in sorted(teams.items())]}
                for s, teams in sorted(sites.items())
            ]
            return {"company": admin.settings.admin_company, "devices": devices, "topology": topology}

        # ---- POST ----------------------------------------------------------------------------------
        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            try:
                if path == "/api/v1/enroll":
                    self._enroll()
                elif path == "/api/v1/report":
                    self._report()
                elif path.startswith("/api/admin/"):
                    origin = self.headers.get("Origin")
                    if origin is not None and origin.rstrip("/") not in {
                        self._origin(),
                        (admin.settings.admin_public_url or "").rstrip("/"),
                    }:
                        self._error(HTTPStatus.FORBIDDEN, "Requests must come from the admin page.")
                        return
                    if path == "/api/admin/jury":
                        self._jury_login()
                        return
                    claims = self._require_admin()
                    if claims is not None:
                        self._admin_post(path, claims)
                else:
                    self._error(HTTPStatus.NOT_FOUND, "Not found.")
            except AegisError as exc:
                self._error(HTTPStatus.BAD_REQUEST, exc.message, exc.hint)

        def _enroll(self) -> None:
            if not admin.limits["enroll"].allow(self._ip()):
                self._error(
                    HTTPStatus.TOO_MANY_REQUESTS, "Too many enrollment attempts. Try again in a minute."
                )
                return
            body = self._body(MAX_SMALL)
            if body is None:
                return
            raw_dev = body.get("device")
            dev: dict[str, Any] = raw_dev if isinstance(raw_dev, dict) else {}
            device = {
                "name": _clean(dev.get("name"), 80, "Unnamed machine"),
                "owner": _clean(dev.get("owner"), 80, "Unknown"),
                "team": _clean(dev.get("team"), 60, "Unassigned"),
                "site": _clean(dev.get("site"), 60, "Unassigned"),
                "os": _clean(dev.get("os"), 60, "unknown"),
                "version": _clean(dev.get("version"), 20, "unknown"),
            }
            device_id, key = admin.db.enroll(_clean(body.get("token"), 200), device)
            self._json(
                HTTPStatus.CREATED,
                {"device_id": device_id, "device_key": key, "company": admin.settings.admin_company},
            )

        def _report(self) -> None:
            if not admin.limits["report"].allow(self._ip()):
                self._error(HTTPStatus.TOO_MANY_REQUESTS, "Too many reports. Try again in a minute.")
                return
            device_id = admin.db.device_for_key(self._bearer())
            if device_id is None:
                self._error(HTTPStatus.UNAUTHORIZED, "This machine is not enrolled or was removed.")
                return
            body = self._body(MAX_REPORT)
            if body is None:
                return
            reviews = body.get("reviews")
            if (
                not isinstance(reviews, list)
                or len(reviews) > 500
                or not all(isinstance(r, dict) for r in reviews)
            ):
                raise ContractError("A report needs a list of reviews.")
            payload = {"sent_at": _clean(body.get("sent_at"), 40), "reviews": reviews}
            admin.db.save_report(device_id, payload, _clean(body.get("version"), 20, "unknown"))
            self._json(HTTPStatus.OK, {"ok": True})

        def _jury_login(self) -> None:
            if not admin.limits["jury"].allow(self._ip()):
                self._error(HTTPStatus.TOO_MANY_REQUESTS, "Too many attempts. Try again in a minute.")
                return
            if admin.jury_code is None:
                self._error(HTTPStatus.NOT_FOUND, "Jury access is not enabled on this server.")
                return
            body = self._body(MAX_SMALL)
            if body is None:
                return
            token = admin.jury_login(_clean(body.get("code"), 200))
            if token is None:
                self._error(HTTPStatus.UNAUTHORIZED, "That access code is not valid.")
                return
            self._json(HTTPStatus.OK, {"token": token, "expires_in": JURY_SESSION_SECONDS})

        def _admin_post(self, path: str, claims: dict[str, Any]) -> None:
            if claims.get("jury"):
                self._error(HTTPStatus.FORBIDDEN, "Jury access is read-only. Nothing was changed.")
                return
            segs = [s for s in path.split("/") if s][2:]
            body = self._body(MAX_SMALL)
            if body is None:
                return
            if segs == ["tokens"]:
                days = int(body.get("days", 7)) if str(body.get("days", 7)).isdigit() else 7
                uses = int(body.get("uses", 25)) if str(body.get("uses", 25)).isdigit() else 25
                token = admin.db.create_token(
                    _clean(body.get("label"), 80, "Enrollment"),
                    str(claims["sub"]),
                    max(1, min(days, 90)),
                    max(1, min(uses, 1000)),
                )
                self._json(HTTPStatus.CREATED, {"token": token})
            elif len(segs) == 3 and segs[0] == "tokens" and segs[2] == "revoke":
                admin.db.revoke_token(segs[1])
                self._json(HTTPStatus.OK, {"ok": True})
            elif len(segs) == 3 and segs[0] == "devices" and segs[2] == "update":
                admin.db.update_device(
                    segs[1],
                    _clean(body.get("name"), 80, "Unnamed machine"),
                    _clean(body.get("team"), 60, "Unassigned"),
                    _clean(body.get("site"), 60, "Unassigned"),
                )
                self._json(HTTPStatus.OK, {"ok": True})
            elif len(segs) == 3 and segs[0] == "devices" and segs[2] == "revoke":
                admin.db.revoke_device(segs[1])
                self._json(HTTPStatus.OK, {"ok": True})
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True


def make_server(admin: Admin, host: str, port: int) -> ThreadingHTTPServer:
    return _Server((host, port), _handler(admin))

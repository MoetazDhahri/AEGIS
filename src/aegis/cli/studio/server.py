"""The Studio HTTP server: loopback only, launch-key and sign-in gated, no external resources on the app page.

Threats handled (docs/THREAT-MODEL.md style):
- Other machines: the socket binds 127.0.0.1 and nothing else (R4). There is no option to change that.
- Other local pages (CSRF, DNS rebinding): every /api call needs the per-launch key (header, or query for
  EventSource and the report frame); the Host header must name our loopback origin; POSTs must come from our
  own Origin and carry JSON. No CORS headers are ever sent, so other origins cannot read responses.
- Who is using it: after the launch key, every /api call except sign-in needs a Studio session, which is
  granted for a Clerk (GitHub) session token verified locally (auth.py), or, only when AEGIS_STUDIO_AUTH=off,
  for a local session. The signed-in name is what approvals record (R7).
- Hostile text (manifests, repository files, model output): the page builds the DOM with textContent only;
  the app page's CSP forbids inline script, eval, remote fetches and framing. Only the sign-in page allows
  Clerk's own script host, and it never sees project data. The report is served in a sandboxed frame.
- Telemetry: none (R11). The Python side calls nothing outside; the browser talks to Clerk only on sign-in.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Empty
from typing import Any
from urllib.parse import parse_qs, urlsplit

from aegis.cli.studio import auth, views
from aegis.cli.studio.jobs import Broker, JobRequest, JobRunner, build_argv, invoke_cli
from aegis.cli.studio.projects import Projects
from aegis.cli.studio.sync import Link, reviews_payload
from aegis.config import Settings
from aegis.errors import AegisError, ConfigError, ContractError
from aegis.ids import AGENT_ID_RE

STATIC = Path(__file__).with_name("static")
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/studio.css": ("studio.css", "text/css; charset=utf-8"),
    "/static/studio.js": ("studio.js", "text/javascript; charset=utf-8"),
    "/static/login.js": ("login.js", "text/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
PAGE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; sandbox"
BODY_LIMITS = {"/api/projects": 6 * 1024 * 1024, "confirm": 512 * 1024}
MAX_BODY = 64 * 1024
LOOPBACK = "127.0.0.1"


def login_csp(fapi: str | None) -> str:
    """The sign-in page alone may load Clerk's script and talk to its Frontend API (Clerk's documented CSP)."""
    clerk = f" https://{fapi}" if fapi else ""
    return (
        f"default-src 'none'; script-src 'self'{clerk} https://challenges.cloudflare.com https://*.protect.clerk.com; "
        f"connect-src 'self'{clerk} https://*.protect.clerk.com:*; img-src 'self' https://img.clerk.com data:; style-src 'self' 'unsafe-inline'; "
        "frame-src https://challenges.cloudflare.com; worker-src 'self' blob:; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )


class Studio:
    """Everything one Studio launch owns: settings, keys, sessions, event broker, job runner, projects."""

    def __init__(self, settings: Settings, *, token: str | None = None) -> None:
        self.settings = settings
        self.token = token or secrets.token_urlsafe(24)
        self.broker = Broker()
        self.jobs = JobRunner(self.broker, invoke_cli)
        self.sessions = auth.Sessions()
        self.projects = Projects(settings.home)
        self.link = Link(settings.home)
        self._sync_lock = threading.Lock()
        self.port = 0
        self.fapi: str | None = None
        self.jwt_key: tuple[int, int] | None = None
        self.auth_problem: str | None = None
        if settings.studio_auth == "clerk":
            try:
                if not settings.clerk_publishable_key or not settings.clerk_jwt_key:
                    raise ConfigError("Clerk is not set up yet.")
                self.fapi = auth.frontend_api(settings.clerk_publishable_key)
                self.jwt_key = auth.parse_rsa_public_key(settings.clerk_jwt_key)
            except ConfigError as exc:
                self.auth_problem = exc.message

    def sync_now(self) -> dict[str, Any]:
        return self.link.push(reviews_payload(self.settings.home / "projects"))

    def sync_soon(self) -> None:
        """Send reviews to the company server in the background; failures are kept in the link status."""
        if self.link.read() is None or not self._sync_lock.acquire(blocking=False):
            return

        def work() -> None:
            try:
                self.sync_now()
            except AegisError:
                pass  # recorded as last_error by Link.push and shown in Settings
            finally:
                self._sync_lock.release()

        threading.Thread(target=work, daemon=True).start()

    def origin_hosts(self) -> set[str]:
        return {f"{LOOPBACK}:{self.port}", f"localhost:{self.port}"}

    def origins(self) -> set[str]:
        return {f"http://{h}" for h in self.origin_hosts()}

    def url(self) -> str:
        # The key travels in the fragment: browsers never send it to the server or put it in Referer.
        return f"http://{LOOPBACK}:{self.port}/#t={self.token}"

    def auth_config(self) -> dict[str, Any]:
        return {
            "mode": self.settings.studio_auth,
            "ready": self.settings.studio_auth == "off" or self.auth_problem is None,
            "problem": self.auth_problem,
            "publishable_key": self.settings.clerk_publishable_key if self.fapi else None,
            "frontend_api": self.fapi,
        }


def _handler(studio: Studio) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "AEGIS-Studio"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - quiet: no access log
            return

        # ---- plumbing --------------------------------------------------------------------------
        def _headers(self, status: int, ctype: str, length: int | None, csp: str = PAGE_CSP) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if length is not None:
                self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            if csp != REPORT_CSP:
                self.send_header("X-Frame-Options", "DENY")
            self.end_headers()

        def _send(self, status: int, body: bytes, ctype: str, csp: str = PAGE_CSP) -> None:
            self._headers(status, ctype, len(body), csp)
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

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in studio.origin_hosts()

        def _token_ok(self, query: dict[str, list[str]], *, allow_query: bool = False) -> bool:
            given = self.headers.get("X-Aegis-Token", "")
            if not given and allow_query:
                given = (query.get("t") or [""])[0]
            return bool(given) and hmac.compare_digest(given.encode(), studio.token.encode())

        def _session(self, query: dict[str, list[str]], *, allow_query: bool = False) -> auth.Session | None:
            given = self.headers.get("X-Aegis-Session", "")
            if not given and allow_query:
                given = (query.get("s") or [""])[0]
            return studio.sessions.get(given)

        # ---- GET -----------------------------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            if not self._host_ok():
                self._error(HTTPStatus.MISDIRECTED_REQUEST, "Studio only answers on its loopback address.")
                return
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            path = parts.path
            if path in STATIC_FILES:
                name, ctype = STATIC_FILES[path]
                self._send(HTTPStatus.OK, (STATIC / name).read_bytes(), ctype)
                return
            if path == "/login":
                self._send(
                    HTTPStatus.OK,
                    (STATIC / "login.html").read_bytes(),
                    "text/html; charset=utf-8",
                    login_csp(studio.fapi),
                )
                return
            if path in ("/api/events", "/report"):
                if (
                    not self._token_ok(query, allow_query=True)
                    or self._session(query, allow_query=True) is None
                ):
                    self._error(HTTPStatus.FORBIDDEN, "Missing key or not signed in.")
                    return
                self._events() if path == "/api/events" else self._report()
                return
            if not path.startswith("/api/"):
                self._error(HTTPStatus.NOT_FOUND, "Not found.")
                return
            if not self._token_ok(query):
                self._error(HTTPStatus.FORBIDDEN, "Missing or wrong Studio key.")
                return
            if path == "/api/auth/config":
                self._json(HTTPStatus.OK, studio.auth_config())
                return
            session = self._session(query)
            if session is None:
                self._error(HTTPStatus.UNAUTHORIZED, "Sign in first.")
                return
            try:
                self._api_get(path, session)
            except AegisError as exc:
                self._error(HTTPStatus.BAD_REQUEST, exc.message, exc.hint)

        do_HEAD = do_GET  # noqa: N815

        def _api_get(self, path: str, session: auth.Session) -> None:
            segs = [s for s in path.split("/") if s][1:]
            if segs == ["admin-link"]:
                self._json(HTTPStatus.OK, studio.link.status())
            elif segs == ["me"]:
                self._json(
                    HTTPStatus.OK,
                    {
                        "display": session.display,
                        "provider": session.provider,
                        "auth": studio.settings.studio_auth,
                    },
                )
            elif segs == ["overview"]:
                data = views.overview(studio.settings)
                data["busy"] = studio.jobs.busy
                data["projects"] = studio.projects.list_for(session.user_id)
                self._json(HTTPStatus.OK, data)
            elif len(segs) == 2 and segs[0] == "agent" and AGENT_ID_RE.fullmatch(segs[1]):
                self._json(HTTPStatus.OK, views.agent_detail(studio.settings, segs[1]))
            elif (
                len(segs) == 3
                and segs[0] == "result"
                and AGENT_ID_RE.fullmatch(segs[1])
                and len(segs[2]) <= 200
            ):
                self._json(HTTPStatus.OK, views.result_detail(studio.settings, segs[1], segs[2]))
            elif len(segs) == 2 and segs[0] == "projects":
                data = studio.projects.get(segs[1], session.user_id)
                self._json(HTTPStatus.OK, {**data, "view": Projects.view(data)})
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")

        # ---- POST ----------------------------------------------------------------------------------
        def _read_json(self, limit: int) -> dict[str, Any] | None:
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
                body = json.loads(self._consume(length))
            except ValueError:
                body = None
            if not isinstance(body, dict):
                self._error(HTTPStatus.BAD_REQUEST, "That request is not valid JSON.")
                return None
            return body

        def do_POST(self) -> None:  # noqa: N802
            if not self._host_ok():
                self._error(HTTPStatus.MISDIRECTED_REQUEST, "Studio only answers on its loopback address.")
                return
            origin = self.headers.get("Origin")
            if origin is not None and urlsplit(origin).netloc not in studio.origin_hosts():
                self._error(HTTPStatus.FORBIDDEN, "Requests must come from the Studio page itself.")
                return
            if not self._token_ok({}):
                self._error(HTTPStatus.FORBIDDEN, "Missing or wrong Studio key.")
                return
            path = urlsplit(self.path).path
            limit = BODY_LIMITS.get(path, BODY_LIMITS["confirm"] if path.endswith("/confirm") else MAX_BODY)
            body = self._read_json(limit)
            if body is None:
                return
            try:
                if path.startswith("/api/auth/"):
                    self._auth(path, body)
                    return
                session = self._session({})
                if session is None:
                    self._error(HTTPStatus.UNAUTHORIZED, "Sign in first.")
                    return
                if path.startswith("/api/admin-link/"):
                    self._admin_link(path, body, session)
                elif path == "/api/run":
                    self._run(body, session)
                elif path == "/api/projects":
                    self._new_project(body, session)
                elif path.startswith("/api/projects/"):
                    self._project_action(path, body, session)
                else:
                    self._error(HTTPStatus.NOT_FOUND, "Not found.")
            except AegisError as exc:
                self._error(HTTPStatus.CONFLICT, exc.message, exc.hint)

        def _auth(self, path: str, body: dict[str, Any]) -> None:
            if path == "/api/auth/signout":
                studio.sessions.drop(self.headers.get("X-Aegis-Session", ""))
                self._json(HTTPStatus.OK, {"ok": True})
            elif path == "/api/auth/local":
                if studio.settings.studio_auth != "off":
                    self._error(
                        HTTPStatus.FORBIDDEN,
                        "Sign in with GitHub. Local sign-in is only on when AEGIS_STUDIO_AUTH=off.",
                    )
                    return
                name = auth.clean_display(body.get("display"), "This PC")
                self._json(
                    HTTPStatus.OK,
                    {"session": studio.sessions.create("local", name, "local"), "display": name},
                )
            elif path == "/api/auth/clerk":
                if studio.jwt_key is None or studio.fapi is None:
                    self._error(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        studio.auth_problem or "Clerk is not set up.",
                        "See the setup steps on the sign-in page.",
                    )
                    return
                claims = auth.verify_clerk_token(
                    str(body.get("token", "")),
                    key=studio.jwt_key,
                    issuer_host=studio.fapi,
                    origins=studio.origins(),
                )
                name = auth.clean_display(body.get("display"), "GitHub user")
                token = studio.sessions.create(str(claims["sub"]), name, "github")
                self._json(HTTPStatus.OK, {"session": token, "display": name})
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")

        def _run(self, body: dict[str, Any], session: auth.Session) -> None:
            options = body.get("options") or {}
            if not isinstance(options, dict):
                raise ContractError("Options must be an object.")
            agent = body.get("agent_id")
            req = JobRequest(
                command=str(body.get("command", "")),
                agent_id=None if agent is None else str(agent),
                options=options,
            )
            if req.command == "approve":
                # R7: the decision is recorded under the signed-in person, not a name typed into the page.
                req.options["by"] = (
                    session.display
                    if session.provider == "local"
                    else f"{session.display} (GitHub {session.user_id[-8:]})"
                )
            if req.agent_id is not None:
                views.require_visible(studio.settings, req.agent_id)
            argv = build_argv(
                studio.settings.home,
                req,
                lambda a: views.manifest_file(views.require_visible(studio.settings, a)),
            )
            self._json(HTTPStatus.ACCEPTED, {"job": studio.jobs.start(argv, req)})

        def _admin_link(self, path: str, body: dict[str, Any], session: auth.Session) -> None:
            action = path.rsplit("/", 1)[-1]
            if action == "connect":
                studio.link.connect(
                    str(body.get("url", "")),
                    str(body.get("token", "")),
                    session.display,
                    str(body.get("name", "")),
                    str(body.get("team", "")),
                    str(body.get("site", "")),
                )
                try:
                    status = studio.sync_now()
                except AegisError:
                    status = studio.link.status()
                self._json(HTTPStatus.OK, status)
            elif action == "sync":
                self._json(HTTPStatus.OK, studio.sync_now())
            elif action == "disconnect":
                studio.link.disconnect()
                self._json(HTTPStatus.OK, studio.link.status())
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")

        def _new_project(self, body: dict[str, Any], session: auth.Session) -> None:
            files = body.get("files")
            if not isinstance(files, list) or not all(isinstance(f, dict) for f in files):
                raise ContractError("Send the files as a list of {path, text}.")
            owner = {"user_id": session.user_id, "display": session.display}
            data = studio.projects.create(str(body.get("name", "")), files, owner)
            studio.sync_soon()
            self._json(HTTPStatus.CREATED, {**data, "view": Projects.view(data)})

        def _project_action(self, path: str, body: dict[str, Any], session: auth.Session) -> None:
            segs = [s for s in path.split("/") if s]
            if len(segs) != 4:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")
                return
            pid, action = segs[2], segs[3]
            if action == "draft":
                if studio.settings.llm_mode == "fake":
                    raise ConfigError(
                        "No AI model is configured for this workspace, so a draft cannot be generated.",
                        hint="Write the description manually, or ask your administrator to configure a model provider.",
                    )
                from aegis.llm import make_client

                data = studio.projects.draft(pid, session.user_id, make_client(studio.settings))
            elif action == "delete":
                studio.projects.delete(pid, session.user_id)
                studio.sync_soon()
                self._json(HTTPStatus.OK, {"deleted": pid})
                return
            elif action == "confirm":
                manifest = body.get("manifest")
                if not isinstance(manifest, dict):
                    raise ContractError("Send the description to confirm.")
                data = studio.projects.confirm(pid, session.user_id, manifest)
                studio.sync_soon()
            else:
                self._error(HTTPStatus.NOT_FOUND, "Not found.")
                return
            self._json(HTTPStatus.OK, {**data, "view": Projects.view(data)})

        # ---- streams -------------------------------------------------------------------------------
        def _events(self) -> None:
            sub, history = studio.broker.subscribe()
            try:
                self._headers(HTTPStatus.OK, "text/event-stream; charset=utf-8", None)
                self.wfile.write(b"retry: 2000\n\n")
                for event in history:
                    self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
                self.wfile.flush()
                while True:
                    try:
                        event = sub.get(timeout=15)
                        self.wfile.write(f"data: {json.dumps(event)}\n\n".encode())
                    except Empty:
                        self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass  # the tab closed; nothing to report
            finally:
                studio.broker.unsubscribe(sub)
                self.close_connection = True

        def _report(self) -> None:
            from aegis.cli.state import db_path, open_store
            from aegis.report import build_report

            if not db_path(studio.settings).is_file():
                body = (
                    "<!doctype html><meta charset=utf-8><p>No findings database yet. Run an audit first.</p>"
                )
                self._send(HTTPStatus.OK, body.encode(), "text/html; charset=utf-8", REPORT_CSP)
                return
            with open_store(studio.settings) as store:
                document = build_report(store)
            self._send(HTTPStatus.OK, document.encode("utf-8"), "text/html; charset=utf-8", REPORT_CSP)

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(studio: Studio, port: int = 0) -> ThreadingHTTPServer:
    server = _Server((LOOPBACK, port), _handler(studio))
    studio.port = int(server.server_address[1])
    return server


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
    thread.start()
    return thread

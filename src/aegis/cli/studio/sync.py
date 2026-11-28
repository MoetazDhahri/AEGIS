"""Send this machine's AEGIS reviews to the company's own AEGIS Admin server (opt-in, after enrollment).

The only network client outside aegis.llm, by decision (DECISIONS: admin space). It talks only to the server
address the user entered when connecting, over HTTPS (plain HTTP is accepted for localhost testing only),
follows no redirects, and never sends anything to the AEGIS developers (R11). What is sent: every review in
this workspace (name, status, confirmed description, findings with explanations, file inventory), never the
stored file contents. The device key is kept in the workspace folder and sent only to that server.
"""

from __future__ import annotations

import json
import platform
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aegis import __version__
from aegis.errors import ConfigError, ContractError

LINK_FILE = "admin_link.json"
TIMEOUT_S = 15


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # never follow a redirect anywhere
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def normalize_url(raw: str) -> str:
    url = raw.strip().rstrip("/")
    parts = urlsplit(url)
    local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        parts.scheme not in {"https", "http"}
        or not parts.hostname
        or parts.path not in {"", "/"}
        or parts.query
    ):
        raise ContractError("Enter the server address only, for example https://aegis-admin.example.com.")
    if parts.scheme == "http" and not local:
        raise ContractError(
            "The company server must use https://.", hint="Plain http is accepted for localhost only."
        )
    return url


def _post(url: str, path: str, body: dict[str, Any], key: str | None = None) -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": f"AEGIS-Studio/{__version__}"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url + path, data=data, headers=headers, method="POST")  # noqa: S310 - https enforced above
    try:
        with _OPENER.open(req, timeout=TIMEOUT_S) as res:
            return dict(json.loads(res.read() or b"{}"))
    except urllib.error.HTTPError as exc:
        try:
            message = json.loads(exc.read()).get("error") or f"The server answered {exc.code}."
        except ValueError:
            message = f"The server answered {exc.code}."
        raise ContractError(str(message)) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ConfigError(
            "The company server could not be reached.", hint="Check the address and your connection."
        ) from exc


class Link:
    """The local record of this machine's enrollment. Holds the device key; lives in the workspace folder."""

    def __init__(self, home: Path) -> None:
        self.path = home / LINK_FILE
        self._lock = threading.Lock()

    def read(self) -> dict[str, Any] | None:
        if not self.path.is_file():
            return None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except ValueError:
            return None
        return data if isinstance(data, dict) and data.get("device_key") else None

    def write(self, data: dict[str, Any]) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
            tmp.replace(self.path)

    def status(self) -> dict[str, Any]:
        data = self.read()
        if not data:
            return {"connected": False}
        return {
            k: data.get(k)
            for k in (
                "url",
                "company",
                "device_name",
                "team",
                "site",
                "connected_at",
                "last_sync",
                "last_error",
            )
        } | {"connected": True}

    def connect(self, url: str, token: str, owner: str, name: str, team: str, site: str) -> dict[str, Any]:
        url = normalize_url(url)
        device = {
            "name": (name.strip() or platform.node() or "This machine")[:80],
            "owner": owner[:80],
            "team": (team.strip() or "Unassigned")[:60],
            "site": (site.strip() or "Unassigned")[:60],
            "os": f"{platform.system()} {platform.release()}"[:60],
            "version": __version__,
        }
        res = _post(url, "/api/v1/enroll", {"token": token.strip(), "device": device})
        if not res.get("device_key"):
            raise ContractError("The server did not return a device key.")
        now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        self.write(
            {
                "url": url,
                "device_id": res.get("device_id"),
                "device_key": res["device_key"],
                "company": str(res.get("company") or "")[:80],
                "device_name": device["name"],
                "team": device["team"],
                "site": device["site"],
                "connected_at": now,
                "last_sync": None,
                "last_error": None,
            }
        )
        return self.status()

    def disconnect(self) -> None:
        with self._lock:
            self.path.unlink(missing_ok=True)

    def push(self, reviews: list[dict[str, Any]]) -> dict[str, Any]:
        data = self.read()
        if not data:
            raise ContractError("This machine is not connected to a company server.")
        now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        try:
            _post(
                data["url"],
                "/api/v1/report",
                {"version": __version__, "sent_at": now, "reviews": reviews},
                data["device_key"],
            )
        except (ContractError, ConfigError) as exc:
            data["last_error"] = exc.message
            self.write(data)
            raise
        data["last_sync"], data["last_error"] = now, None
        self.write(data)
        return self.status()


def reviews_payload(projects_root: Path) -> list[dict[str, Any]]:
    """Every review in this workspace, as stored: description, findings and inventory, without file contents."""
    out: list[dict[str, Any]] = []
    if not projects_root.is_dir():
        return out
    for p in sorted(projects_root.glob("p*/project.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        confirmed = data.get("state") == "confirmed"
        out.append(
            {
                "id": data.get("id"),
                "name": data.get("name"),
                "state": data.get("state"),
                "created": data.get("created"),
                "confirmed_at": data.get("confirmed_at"),
                "reviewer": (data.get("owner") or {}).get("display"),
                "description": data.get("confirmed")
                if confirmed
                else data.get("draft") or data.get("partial"),
                "findings": data.get("findings") if confirmed else data.get("auto_findings") or [],
                "inventory": data.get("inventory"),
            }
        )
    return out

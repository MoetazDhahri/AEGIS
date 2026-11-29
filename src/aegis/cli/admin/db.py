"""Admin storage: Postgres in production (DATABASE_URL, e.g. Neon), SQLite for local runs and tests.

Every query is written out in full for each backend (``?`` for SQLite, ``%s`` for Postgres): SQL is always a
literal string at the call site (tests/test_architecture.py::test_sql_is_parameterized).
Secrets are never stored: device keys and enrollment tokens are kept as SHA-256 digests.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aegis.errors import ConfigError, ContractError

MAX_REPORTS_KEPT = 20  # history per device; the dashboard uses the latest


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class AdminDB:
    def __init__(self, url: str | None, sqlite_path: Path) -> None:
        self._lock = threading.Lock()
        # Hosting dashboards keep a trailing newline when a value is pasted with Enter, and libpq then rejects
        # the last query parameter ("invalid channel_binding value"). Surrounding whitespace is never meaningful.
        url = (url or "").strip() or None
        self.pg = bool(url)
        if url:
            try:
                import psycopg  # type: ignore[import-not-found,unused-ignore]  # optional [admin] extra
            except ImportError as exc:
                raise ConfigError(
                    "DATABASE_URL is set but the Postgres driver is not installed.",
                    hint='Install the admin extra: pip install ".[admin]".',
                ) from exc
            self._pg = psycopg.connect(url, autocommit=True)
            with self._lock:
                c = self._pg
                c.execute(
                    "CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, team TEXT NOT NULL, site TEXT NOT NULL, os TEXT NOT NULL, version TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, enrolled_at TEXT NOT NULL, last_seen TEXT, revoked INTEGER NOT NULL DEFAULT 0)"
                )
                c.execute(
                    "CREATE TABLE IF NOT EXISTS enroll_tokens (token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, uses_left INTEGER NOT NULL)"
                )
                c.execute(
                    "CREATE TABLE IF NOT EXISTS reports (id BIGSERIAL PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id), received_at TEXT NOT NULL, payload TEXT NOT NULL)"
                )
                c.execute("CREATE INDEX IF NOT EXISTS idx_reports_device ON reports(device_id, id)")
        else:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            self._sq = sqlite3.connect(str(sqlite_path), check_same_thread=False)
            self._sq.execute("PRAGMA foreign_keys=ON")
            with self._lock:
                sq = self._sq
                sq.execute(
                    "CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, team TEXT NOT NULL, site TEXT NOT NULL, os TEXT NOT NULL, version TEXT NOT NULL, secret_hash TEXT NOT NULL UNIQUE, enrolled_at TEXT NOT NULL, last_seen TEXT, revoked INTEGER NOT NULL DEFAULT 0)"
                )
                sq.execute(
                    "CREATE TABLE IF NOT EXISTS enroll_tokens (token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, uses_left INTEGER NOT NULL)"
                )
                sq.execute(
                    "CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id), received_at TEXT NOT NULL, payload TEXT NOT NULL)"
                )
                sq.execute("CREATE INDEX IF NOT EXISTS idx_reports_device ON reports(device_id, id)")
                sq.commit()

    @contextmanager
    def _tx(self) -> Iterator[Any]:
        with self._lock:
            if self.pg:
                with self._pg.transaction():
                    yield self._pg
            else:
                try:
                    yield self._sq
                    self._sq.commit()
                except BaseException:
                    self._sq.rollback()
                    raise

    # ---- enrollment tokens -----------------------------------------------------------------------
    def create_token(self, label: str, created_by: str, days: int, uses: int) -> str:
        token = "aegis_enroll_" + secrets.token_urlsafe(24)
        row = (
            digest(token),
            label[:80],
            created_by[:120],
            now_iso(),
            (datetime.now(UTC) + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            uses,
        )
        with self._tx() as c:
            if self.pg:
                c.execute("INSERT INTO enroll_tokens VALUES (%s, %s, %s, %s, %s, %s)", row)
            else:
                c.execute("INSERT INTO enroll_tokens VALUES (?, ?, ?, ?, ?, ?)", row)
        return token

    def list_tokens(self) -> list[dict[str, Any]]:
        with self._tx() as c:
            if self.pg:
                rows = c.execute(
                    "SELECT token_hash, label, created_by, created_at, expires_at, uses_left FROM enroll_tokens ORDER BY created_at DESC"
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT token_hash, label, created_by, created_at, expires_at, uses_left FROM enroll_tokens ORDER BY created_at DESC"
                ).fetchall()
        keys = ("id", "label", "created_by", "created_at", "expires_at", "uses_left")
        return [dict(zip(keys, (r[0][:12], *r[1:]), strict=True)) for r in rows]

    def revoke_token(self, token_id: str) -> None:
        with self._tx() as c:
            if self.pg:
                c.execute("DELETE FROM enroll_tokens WHERE token_hash LIKE %s", (token_id[:12] + "%",))
            else:
                c.execute("DELETE FROM enroll_tokens WHERE token_hash LIKE ?", (token_id[:12] + "%",))

    # ---- devices -----------------------------------------------------------------------------------
    def enroll(self, token: str, device: dict[str, str]) -> tuple[str, str]:
        """Spend one use of ``token`` and create a device. Returns (device id, device key: shown once)."""
        h = digest(token)
        now = now_iso()
        device_id = "dev_" + secrets.token_hex(8)
        key = "aegis_device_" + secrets.token_urlsafe(32)
        row = (
            device_id,
            device["name"],
            device["owner"],
            device["team"],
            device["site"],
            device["os"],
            device["version"],
            digest(key),
            now,
            now,
        )
        with self._tx() as c:
            if self.pg:
                found = c.execute(
                    "SELECT expires_at, uses_left FROM enroll_tokens WHERE token_hash = %s FOR UPDATE", (h,)
                ).fetchone()
            else:
                found = c.execute(
                    "SELECT expires_at, uses_left FROM enroll_tokens WHERE token_hash = ?", (h,)
                ).fetchone()
            if found is None or found[0] < now or found[1] < 1:
                raise ContractError(
                    "This enrollment token is not valid.", hint="Ask your administrator for a new one."
                )
            if self.pg:
                c.execute("UPDATE enroll_tokens SET uses_left = uses_left - 1 WHERE token_hash = %s", (h,))
                c.execute(
                    "INSERT INTO devices (id, name, owner, team, site, os, version, secret_hash, enrolled_at, last_seen) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    row,
                )
            else:
                c.execute("UPDATE enroll_tokens SET uses_left = uses_left - 1 WHERE token_hash = ?", (h,))
                c.execute(
                    "INSERT INTO devices (id, name, owner, team, site, os, version, secret_hash, enrolled_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
        return device_id, key

    def device_for_key(self, key: str) -> str | None:
        with self._tx() as c:
            if self.pg:
                row = c.execute(
                    "SELECT id FROM devices WHERE secret_hash = %s AND revoked = 0", (digest(key),)
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT id FROM devices WHERE secret_hash = ? AND revoked = 0", (digest(key),)
                ).fetchone()
        return str(row[0]) if row else None

    def save_report(self, device_id: str, payload: dict[str, Any], version: str) -> None:
        now = now_iso()
        text = json.dumps(payload)
        with self._tx() as c:
            if self.pg:
                c.execute(
                    "INSERT INTO reports (device_id, received_at, payload) VALUES (%s, %s, %s)",
                    (device_id, now, text),
                )
                c.execute(
                    "UPDATE devices SET last_seen = %s, version = %s WHERE id = %s", (now, version, device_id)
                )
                c.execute(
                    "DELETE FROM reports WHERE device_id = %s AND id NOT IN (SELECT id FROM reports WHERE device_id = %s ORDER BY id DESC LIMIT %s)",
                    (device_id, device_id, MAX_REPORTS_KEPT),
                )
            else:
                c.execute(
                    "INSERT INTO reports (device_id, received_at, payload) VALUES (?, ?, ?)",
                    (device_id, now, text),
                )
                c.execute(
                    "UPDATE devices SET last_seen = ?, version = ? WHERE id = ?", (now, version, device_id)
                )
                c.execute(
                    "DELETE FROM reports WHERE device_id = ? AND id NOT IN (SELECT id FROM reports WHERE device_id = ? ORDER BY id DESC LIMIT ?)",
                    (device_id, device_id, MAX_REPORTS_KEPT),
                )

    def devices(self) -> list[dict[str, Any]]:
        with self._tx() as c:
            if self.pg:
                rows = c.execute(
                    "SELECT id, name, owner, team, site, os, version, enrolled_at, last_seen, revoked FROM devices ORDER BY site, team, name"
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT id, name, owner, team, site, os, version, enrolled_at, last_seen, revoked FROM devices ORDER BY site, team, name"
                ).fetchall()
        keys = ("id", "name", "owner", "team", "site", "os", "version", "enrolled_at", "last_seen", "revoked")
        return [dict(zip(keys, r, strict=True)) | {"revoked": bool(r[9])} for r in rows]

    def latest_report(self, device_id: str) -> dict[str, Any] | None:
        with self._tx() as c:
            if self.pg:
                row = c.execute(
                    "SELECT received_at, payload FROM reports WHERE device_id = %s ORDER BY id DESC LIMIT 1",
                    (device_id,),
                ).fetchone()
            else:
                row = c.execute(
                    "SELECT received_at, payload FROM reports WHERE device_id = ? ORDER BY id DESC LIMIT 1",
                    (device_id,),
                ).fetchone()
        if row is None:
            return None
        return {"received_at": row[0], **json.loads(row[1])}

    def update_device(self, device_id: str, name: str, team: str, site: str) -> None:
        with self._tx() as c:
            if self.pg:
                c.execute(
                    "UPDATE devices SET name = %s, team = %s, site = %s WHERE id = %s",
                    (name, team, site, device_id),
                )
            else:
                c.execute(
                    "UPDATE devices SET name = ?, team = ?, site = ? WHERE id = ?",
                    (name, team, site, device_id),
                )

    def revoke_device(self, device_id: str) -> None:
        with self._tx() as c:
            if self.pg:
                c.execute("UPDATE devices SET revoked = 1 WHERE id = %s", (device_id,))
            else:
                c.execute("UPDATE devices SET revoked = 1 WHERE id = ?", (device_id,))

    # ---- demo workspace ----------------------------------------------------------------------------
    def has_demo(self) -> bool:
        """True once the demo workspace was seeded (its first machine always has the id ``demo_01``)."""
        with self._tx() as c:
            if self.pg:
                row = c.execute("SELECT COUNT(*) FROM devices WHERE id = %s", ("demo_01",)).fetchone()
            else:
                row = c.execute("SELECT COUNT(*) FROM devices WHERE id = ?", ("demo_01",)).fetchone()
        return bool(row and row[0])

    def seed_demo(self, machines: list[dict[str, Any]], version: str) -> int:
        """Insert the synthetic demo machines and one review each. Does nothing if they are already there.

        Their device keys are random and never shown, so no demo machine can ever send a report."""
        if self.has_demo():
            return 0
        now = datetime.now(UTC)
        enrolled = (now - timedelta(days=14)).isoformat(timespec="seconds").replace("+00:00", "Z")
        with self._tx() as c:
            for m in machines:
                seen = (now - timedelta(minutes=int(m["minutes_since_report"]))).isoformat(timespec="seconds")
                seen = seen.replace("+00:00", "Z")
                device = (m["id"], m["name"], m["owner"], m["team"], m["site"], m["os"], version,
                          digest(secrets.token_urlsafe(32)), enrolled, seen)  # fmt: skip
                payload = json.dumps({"version": version, "sent_at": seen, "reviews": [m["review"]]})
                if self.pg:
                    c.execute(
                        "INSERT INTO devices (id, name, owner, team, site, os, version, secret_hash, enrolled_at, last_seen) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        device,
                    )
                    c.execute(
                        "INSERT INTO reports (device_id, received_at, payload) VALUES (%s, %s, %s)",
                        (m["id"], seen, payload),
                    )
                else:
                    c.execute(
                        "INSERT INTO devices (id, name, owner, team, site, os, version, secret_hash, enrolled_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        device,
                    )
                    c.execute(
                        "INSERT INTO reports (device_id, received_at, payload) VALUES (?, ?, ?)",
                        (m["id"], seen, payload),
                    )
        return len(machines)

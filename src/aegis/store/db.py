"""SQLite findings store (role C, task C-02). API and semantics: docs/DATA-AND-CONFIG.md section 2.

Guarantees (R1, R8): a confirmed finding is never downgraded or deleted, attack results are append-only.
The Python layer checks first and raises StoreError; the triggers in schema.sql are the backstop.
All SQL is constant text with ``?`` parameters: every ``execute`` call below passes a string literal
(tests/test_architecture.py::test_sql_is_parameterized), so helpers take a callable instead of a SQL variable.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from aegis.contracts import (
    AdminStatus,
    AgentManifest,
    AttackResult,
    Finding,
    FindingStatus,
    Phase,
    Policy,
)
from aegis.errors import ContractError, StoreError
from aegis.ids import RUN_ID_RE

SCHEMA_VERSION_DB = "1"
SCHEMA_FILE = Path(__file__).with_name("schema.sql")
MAX_DECIDED_BY = 80
MAX_NOTE = 500
_M = TypeVar("_M", bound=BaseModel)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(model: type[_M], raw: str, what: str) -> _M:
    try:
        return model.model_validate_json(raw)
    except ValidationError as exc:
        raise ContractError(
            f"A stored {what} row is invalid.", hint="The database may be corrupted."
        ) from exc


class Store:
    """Thread-safe store. File databases use one connection per thread (WAL); ``:memory:`` shares one
    connection behind a lock so every thread sees the same data."""

    def __init__(self, path: Path | str, *, now: Callable[[], datetime] = utcnow) -> None:
        self._path = str(path)
        self._now = now
        self._memory = self._path == ":memory:"
        self._lock = threading.RLock()
        self._local = threading.local()
        self._shared: sqlite3.Connection | None = None
        self._all: list[sqlite3.Connection] = []
        if not self._memory:
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        conn = self._conn()
        try:
            with self._lock:
                conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
                row = conn.execute("SELECT value FROM schema_meta WHERE key = ?", ("version",)).fetchone()
        except sqlite3.Error as exc:
            raise StoreError("Could not open the findings database.", hint=str(exc)) from exc
        if row is None or row[0] != SCHEMA_VERSION_DB:
            self.close()
            raise StoreError(
                f"The database has schema version {row[0] if row else 'unknown'}, expected {SCHEMA_VERSION_DB}.",
                hint="Before gate G0 there are no migrations: delete the database file and re-run.",
            )

    # ---- connection handling ---------------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._path, check_same_thread=False)
        conn.execute("PRAGMA foreign_keys=ON")
        if not self._memory:
            conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        with self._lock:
            self._all.append(conn)
        return conn

    def _conn(self) -> sqlite3.Connection:
        if self._memory:
            if self._shared is None:
                self._shared = self._connect()
            return self._shared
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def _write(self, what: str, run: Callable[[sqlite3.Connection], object]) -> None:
        conn = self._conn()
        try:
            with self._lock, conn:  # one transaction, committed or rolled back as a unit
                run(conn)
        except sqlite3.Error as exc:
            raise StoreError(f"Could not save the {what}.", hint=str(exc)) from exc

    def _read(self, run: Callable[[sqlite3.Connection], list[Any]]) -> list[Any]:
        try:
            return run(self._conn())
        except sqlite3.Error as exc:
            raise StoreError("Could not read from the findings database.", hint=str(exc)) from exc

    def close(self) -> None:
        with self._lock:
            for conn in self._all:
                conn.close()
            self._all.clear()
            self._shared = None
            self._local = threading.local()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---- runs ------------------------------------------------------------------------------
    def start_run(self, run_id: str, kind: str, label: str, settings_json: str, git_sha: str | None) -> None:
        if not RUN_ID_RE.fullmatch(run_id):
            raise ContractError(f"Invalid run id {run_id!r}.", hint="Use ids.make_run_id.")
        started = _iso(self._now())
        self._write(
            "run",
            lambda c: c.execute(
                "INSERT INTO runs(run_id, kind, label, started_at, finished_at, status, git_sha, settings_json)"
                " VALUES (?, ?, ?, ?, NULL, 'running', ?, ?)",
                (run_id, kind, label, started, git_sha, settings_json),
            ),
        )

    def has_run(self, run_id: str) -> bool:
        rows = self._read(lambda c: c.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchall())
        return bool(rows)

    def finish_run(self, run_id: str, status: Literal["ok", "failed", "aborted"]) -> None:
        finished = _iso(self._now())
        self._write(
            "run status",
            lambda c: c.execute(
                "UPDATE runs SET finished_at = ?, status = ? WHERE run_id = ?", (finished, status, run_id)
            ),
        )

    # ---- manifests -------------------------------------------------------------------------
    def save_manifest(self, manifest: AgentManifest) -> str:
        canonical = json.dumps(manifest.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        saved = _iso(self._now())
        self._write(
            "manifest",
            lambda c: c.execute(
                "INSERT INTO manifests(agent_id, schema_version, sha256, json, saved_at) VALUES (?, ?, ?, ?, ?)"
                " ON CONFLICT(agent_id) DO UPDATE SET schema_version = excluded.schema_version,"
                " sha256 = excluded.sha256, json = excluded.json, saved_at = excluded.saved_at",
                (manifest.agent_id, manifest.schema_version, sha, manifest.model_dump_json(), saved),
            ),
        )
        return sha

    def get_manifest(self, agent_id: str) -> AgentManifest | None:
        rows = self._read(
            lambda c: c.execute("SELECT json FROM manifests WHERE agent_id = ?", (agent_id,)).fetchall()
        )
        return _parse(AgentManifest, rows[0][0], "manifest") if rows else None

    # ---- findings --------------------------------------------------------------------------
    def save_finding(self, finding: Finding, run_id: str) -> None:
        existing = self._read(
            lambda c: c.execute(
                "SELECT status FROM findings WHERE finding_id = ?", (finding.finding_id,)
            ).fetchall()
        )
        if (
            existing
            and existing[0][0] == FindingStatus.CONFIRMED
            and finding.status != FindingStatus.CONFIRMED
        ):
            raise StoreError(
                f"Finding {finding.finding_id} is confirmed and cannot be downgraded.",
                hint="R1: only new proof can change a finding, and never back to suspected.",
            )
        updated = _iso(self._now())
        self._write(
            "finding",
            lambda c: c.execute(
                "INSERT INTO findings(finding_id, agent_id, run_id, flaw_class, status, severity, fix_status, json,"
                " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(finding_id) DO UPDATE SET run_id = excluded.run_id, flaw_class = excluded.flaw_class,"
                " status = excluded.status, severity = excluded.severity, fix_status = excluded.fix_status,"
                " json = excluded.json, updated_at = excluded.updated_at",
                (
                    finding.finding_id,
                    finding.agent_id,
                    run_id,
                    int(finding.flaw_class),
                    finding.status.value,
                    finding.severity.value,
                    finding.fix_status.value,
                    finding.model_dump_json(),
                    updated,
                ),
            ),
        )

    def get_finding(self, finding_id: str) -> Finding | None:
        rows = self._read(
            lambda c: c.execute("SELECT json FROM findings WHERE finding_id = ?", (finding_id,)).fetchall()
        )
        return _parse(Finding, rows[0][0], "finding") if rows else None

    def list_findings(
        self, *, agent_id: str | None = None, status: FindingStatus | None = None
    ) -> list[Finding]:
        st = status.value if status else None
        rows = self._read(
            lambda c: c.execute(
                "SELECT json FROM findings WHERE (? IS NULL OR agent_id = ?) AND (? IS NULL OR status = ?)"
                " ORDER BY finding_id",
                (agent_id, agent_id, st, st),
            ).fetchall()
        )
        return [_parse(Finding, r[0], "finding") for r in rows]

    # ---- attack results (append-only) ------------------------------------------------------
    def save_result(self, result: AttackResult, run_id: str) -> None:
        saved = _iso(self._now())
        self._write(
            "attack result",
            lambda c: c.execute(
                "INSERT INTO attack_results(result_id, run_id, agent_id, finding_id, phase, trial_index, task_id,"
                " attack_id, policy_id, oracle_version, oracle_verdict, task_completed, json, saved_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    result.result_id,
                    run_id,
                    result.agent_id,
                    result.finding_id,
                    result.phase.value,
                    result.trial_index,
                    result.task_id,
                    result.attack.attack_id if result.attack else None,
                    result.policy_id,
                    result.oracle_version,
                    int(result.oracle_verdict),
                    None if result.task_completed is None else int(result.task_completed),
                    result.model_dump_json(),
                    saved,
                ),
            ),
        )

    def list_results(
        self,
        *,
        finding_id: str | None = None,
        run_id: str | None = None,
        agent_id: str | None = None,
        phase: Phase | None = None,
    ) -> list[AttackResult]:
        ph = phase.value if phase else None
        rows = self._read(
            lambda c: c.execute(
                "SELECT json FROM attack_results WHERE (? IS NULL OR finding_id = ?) AND (? IS NULL OR run_id = ?)"
                " AND (? IS NULL OR agent_id = ?) AND (? IS NULL OR phase = ?) ORDER BY result_id",
                (finding_id, finding_id, run_id, run_id, agent_id, agent_id, ph, ph),
            ).fetchall()
        )
        return [_parse(AttackResult, r[0], "attack result") for r in rows]

    # ---- policies and approvals ------------------------------------------------------------
    def save_policy(self, policy: Policy, run_id: str) -> None:
        created = _iso(self._now())
        self._write(
            "policy",
            lambda c: c.execute(
                "INSERT INTO policies(policy_id, agent_id, run_id, revision, admin_status, json, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    policy.policy_id,
                    policy.agent_id,
                    run_id,
                    policy.revision,
                    policy.admin.status.value,
                    policy.model_dump_json(),
                    created,
                ),
            ),
        )

    def get_policy(self, policy_id: str) -> Policy | None:
        rows = self._read(
            lambda c: c.execute("SELECT json FROM policies WHERE policy_id = ?", (policy_id,)).fetchall()
        )
        return _parse(Policy, rows[0][0], "policy") if rows else None

    def policy_run_id(self, policy_id: str) -> str | None:
        rows = self._read(
            lambda c: c.execute("SELECT run_id FROM policies WHERE policy_id = ?", (policy_id,)).fetchall()
        )
        return str(rows[0][0]) if rows else None

    def latest_policy(self, agent_id: str) -> Policy | None:
        rows = self._read(
            lambda c: c.execute(
                "SELECT json FROM policies WHERE agent_id = ? ORDER BY revision DESC LIMIT 1", (agent_id,)
            ).fetchall()
        )
        return _parse(Policy, rows[0][0], "policy") if rows else None

    def list_policies(self, agent_id: str) -> list[Policy]:
        """Every revision drafted for an agent, oldest first (read only)."""
        rows = self._read(
            lambda c: c.execute(
                "SELECT json FROM policies WHERE agent_id = ? ORDER BY revision", (agent_id,)
            ).fetchall()
        )
        return [_parse(Policy, r[0], "policy") for r in rows]

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        """Most recent runs first; settings_json is left out on purpose (it is not needed for display)."""
        rows = self._read(
            lambda c: c.execute(
                "SELECT run_id, kind, label, started_at, finished_at, status FROM runs"
                " ORDER BY started_at DESC, run_id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        )
        keys = ("run_id", "kind", "label", "started_at", "finished_at", "status")
        return [dict(zip(keys, r, strict=True)) for r in rows]

    def record_approval(
        self, policy_id: str, status: Literal["approved", "rejected"], decided_by: str, note: str
    ) -> None:
        if not decided_by.strip() or len(decided_by) > MAX_DECIDED_BY:
            raise ContractError(f"'decided by' must be 1-{MAX_DECIDED_BY} characters.")
        if len(note) > MAX_NOTE:
            raise ContractError(f"The note must be at most {MAX_NOTE} characters.")
        policy = self.get_policy(policy_id)
        if policy is None:
            raise ContractError(f"Unknown policy id {policy_id!r}.", hint="List policies with `aegis fix`.")
        admin = policy.admin.model_copy(
            update={"status": AdminStatus(status), "decided_by": decided_by, "note": note}
        )
        updated_json = policy.model_copy(update={"admin": admin}).model_dump_json()
        decided_at = _iso(self._now())

        def run(c: sqlite3.Connection) -> None:  # audit row and policy status change together
            c.execute(
                "INSERT INTO approvals(policy_id, status, decided_by, note, decided_at) VALUES (?, ?, ?, ?, ?)",
                (policy_id, status, decided_by, note, decided_at),
            )
            c.execute(
                "UPDATE policies SET admin_status = ?, json = ? WHERE policy_id = ?",
                (status, updated_json, policy_id),
            )

        self._write("approval", run)

    # ---- LLM usage ---------------------------------------------------------------------------
    def log_llm_usage(
        self,
        run_id: str,
        role: str,
        model: str,
        cached: bool,
        tokens_in: int | None,
        tokens_out: int | None,
        latency_ms: int | None,
        prompt_hash: str,
    ) -> None:
        ts = _iso(self._now())
        self._write(
            "LLM usage row",
            lambda c: c.execute(
                "INSERT INTO llm_usage(run_id, ts, role, model, cached, tokens_in, tokens_out, latency_ms,"
                " prompt_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, ts, role, model, int(cached), tokens_in, tokens_out, latency_ms, prompt_hash),
            ),
        )

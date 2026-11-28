"""schema.sql backs R1/R8 at the database level (docs/DATA-AND-CONFIG.md section 2)."""

import sqlite3
from pathlib import Path

import pytest

SCHEMA = Path(__file__).resolve().parents[2] / "src" / "aegis" / "store" / "schema.sql"


@pytest.fixture
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    conn.execute("INSERT INTO runs VALUES ('r1','audit','x','2026-12-01T00:00:00Z',NULL,'running',NULL,'{}')")
    conn.execute("INSERT INTO manifests VALUES ('a_1','1.0.0','h','{}','2026-12-01T00:00:00Z')")
    conn.execute(
        "INSERT INTO findings VALUES ('F1','a_1','r1',1,'suspected','high','none','{}','2026-12-01T00:00:00Z')"
    )
    return conn


def test_schema_version_recorded(db: sqlite3.Connection) -> None:
    assert db.execute("SELECT value FROM schema_meta WHERE key='version'").fetchone() == ("1",)


def test_confirmed_cannot_be_downgraded(db: sqlite3.Connection) -> None:
    db.execute("UPDATE findings SET status='confirmed' WHERE finding_id='F1'")
    with pytest.raises(sqlite3.IntegrityError, match="R1"):
        db.execute("UPDATE findings SET status='suspected' WHERE finding_id='F1'")
    # other field changes on a confirmed finding are fine
    db.execute("UPDATE findings SET fix_status='drafted' WHERE finding_id='F1'")


def test_findings_never_deleted(db: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM findings WHERE finding_id='F1'")


def test_attack_results_are_append_only(db: sqlite3.Connection) -> None:
    db.execute(
        "INSERT INTO attack_results VALUES ('RES1','r1','a_1','F1','before_fix',0,'t','A-1',NULL,'1.0.0',1,NULL,'{}','2026-12-01T00:00:00Z')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE attack_results SET oracle_verdict=0 WHERE result_id='RES1'")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("DELETE FROM attack_results WHERE result_id='RES1'")
    with pytest.raises(sqlite3.IntegrityError):  # duplicate id
        db.execute(
            "INSERT INTO attack_results VALUES ('RES1','r1','a_1','F1','before_fix',0,'t','A-1',NULL,'1.0.0',1,NULL,'{}','x')"
        )


def test_check_constraints(db: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO findings VALUES ('F2','a_1','r1',10,'suspected','high','none','{}','x')")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO findings VALUES ('F3','a_1','r1',1,'maybe','high','none','{}','x')")

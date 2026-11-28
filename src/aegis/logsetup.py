"""Logging setup: JSON-lines file + human console, with secret redaction. Spec: docs/ERRORS-AND-LOGGING.md."""

from __future__ import annotations

import json
import logging
import re
import sys
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

KEY_SHAPED = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
REDACTED = "[REDACTED]"
MAX_MESSAGE_CHARS = 2000
_STD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class RedactingFilter(logging.Filter):
    """Masks configured secret values and key-shaped strings in message and extra fields."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = [s for s in secrets if s and len(s) >= 6]

    def scrub(self, text: str) -> str:
        for s in self._secrets:
            text = text.replace(s, REDACTED)
        return KEY_SHAPED.sub(REDACTED, text)

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.scrub(record.getMessage())[:MAX_MESSAGE_CHARS]
        record.args = ()
        for k, v in list(record.__dict__.items()):
            if k not in _STD and isinstance(v, str):
                record.__dict__[k] = self.scrub(v)
        return True


class JsonFormatter(logging.Formatter):
    def __init__(self, run_id: str | None) -> None:
        super().__init__()
        self._run_id = run_id

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "run_id": self._run_id,
            "event": getattr(record, "event", "message"),
            "msg": record.getMessage(),
        }
        for k, v in record.__dict__.items():
            if k not in _STD and k not in payload:
                payload[k] = v
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(
    *,
    level: str = "INFO",
    log_file: Path | None = None,
    run_id: str | None = None,
    secrets: Iterable[str] = (),
) -> None:
    """Idempotent. Console (stderr, human) always; JSON-lines file when ``log_file`` is given."""
    root = logging.getLogger("aegis")
    root.handlers.clear()
    root.setLevel(level)
    root.propagate = False
    redactor = RedactingFilter(secrets)
    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    console.addFilter(redactor)
    root.addHandler(console)
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(JsonFormatter(run_id))
        fh.addFilter(redactor)
        root.addHandler(fh)


def log_event(
    logger: logging.Logger, event: str, msg: str, *, level: int = logging.INFO, **fields: Any
) -> None:
    """Emit a structured event. ``event`` MUST be one of the names in docs/ERRORS-AND-LOGGING.md section 3."""
    logger.log(level, msg, extra={"event": event, **fields})

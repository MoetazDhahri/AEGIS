"""Run CLI commands for Studio, one at a time, in-process, and stream what they print.

Studio never re-implements a command: it calls the same Typer app with a fixed, validated argument list
(`--json` where the command has it), so every guard the CLI has (scope lock, approval rules, policy
uniqueness) applies unchanged. No subprocess and no shell are used (R6).

One job at a time: commands share one SQLite file, and the output capture below swaps the process-wide
stdout/stderr while a job runs.
"""

from __future__ import annotations

import io
import json
import queue
import threading
import time
from collections import deque
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis.errors import ContractError
from aegis.ids import POLICY_ID_RE

COMMANDS = ("register", "audit", "prove", "fix", "retest", "approve")
MAX_BY = 80
MAX_NOTE = 500


class Broker:
    """Fan-out of events to every open Studio tab, with a short history for late joiners."""

    def __init__(self, history: int = 400) -> None:
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[dict[str, Any]]] = []
        self._history: deque[dict[str, Any]] = deque(maxlen=history)
        self._seq = 0

    def publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            event = {**event, "seq": self._seq, "ts": time.time()}
            self._history.append(event)
            for sub in self._subs:
                sub.put(event)

    def subscribe(self) -> tuple[queue.Queue[dict[str, Any]], list[dict[str, Any]]]:
        sub: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=2000)
        with self._lock:
            self._subs.append(sub)
            return sub, list(self._history)

    def unsubscribe(self, sub: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)


class _LineStream(io.TextIOBase):
    """A text stream that publishes every complete line as a `log` event (the CLI's human stderr)."""

    def __init__(self, emit: Callable[[str], None]) -> None:
        self._emit = emit
        self._buf = ""

    def writable(self) -> bool:
        return True

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return "utf-8"

    def write(self, s: str) -> int:
        self._buf += s
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            if line.strip():
                self._emit(line.rstrip())
        return len(s)

    def flush(self) -> None:
        if self._buf.strip():
            self._emit(self._buf.rstrip())
        self._buf = ""


@dataclass
class JobRequest:
    command: str
    agent_id: str | None = None
    options: dict[str, Any] = field(default_factory=dict)


def build_argv(home: Path, req: JobRequest, manifest_for: Callable[[str], Path]) -> list[str]:
    """Fixed argument lists only. Values are validated here and again by the CLI itself."""
    if req.command not in COMMANDS:
        raise ContractError(f"Studio cannot run {req.command!r}.")
    base = ["--home", str(home)]
    opts = req.options
    if req.command == "approve":
        policy_id = str(opts.get("policy_id", ""))
        by = str(opts.get("by", "")).strip()
        note = str(opts.get("note", ""))
        if not POLICY_ID_RE.fullmatch(policy_id):
            raise ContractError("That is not a policy id.")
        if not by or len(by) > MAX_BY or len(note) > MAX_NOTE:
            raise ContractError(
                f"Give your name (1-{MAX_BY} characters) and at most {MAX_NOTE} characters of note."
            )
        argv = [*base, "approve", policy_id, f"--by={by}", f"--note={note}"]
        return [*argv, "--reject"] if opts.get("reject") is True else argv
    if req.agent_id is None:
        raise ContractError("Pick an agent first.")
    agent = req.agent_id
    if req.command == "register":
        return [*base, "targets", "register", agent, f"--manifest={manifest_for(agent)}"]
    argv = [*base, req.command, agent, "--json"]
    if req.command in ("audit", "fix") and opts.get("no_llm") is True:
        argv.append("--no-llm")
    if req.command in ("prove", "retest") and "trials" in opts:
        trials = opts["trials"]
        if not isinstance(trials, int) or isinstance(trials, bool) or not 1 <= trials <= 50:
            raise ContractError("Trials must be a whole number from 1 to 50.")
        argv.append(f"--trials={trials}")
    return argv


class JobRunner:
    def __init__(self, broker: Broker, invoke: Callable[[list[str]], int]) -> None:
        self._broker = broker
        self._invoke = invoke
        self._lock = threading.Lock()
        self._busy: str | None = None
        self._counter = 0

    @property
    def busy(self) -> str | None:
        return self._busy

    def start(self, argv: list[str], req: JobRequest) -> str:
        with self._lock:
            if self._busy is not None:
                raise ContractError("Another command is still running.", hint="Wait for it to finish.")
            self._counter += 1
            job_id = f"job-{self._counter}"
            self._busy = job_id
        thread = threading.Thread(target=self._run, args=(job_id, argv, req), daemon=True)
        thread.start()
        return job_id

    def _run(self, job_id: str, argv: list[str], req: JobRequest) -> None:
        shown = " ".join(a for a in argv[2:] if not a.startswith("--home"))
        meta = {"job": job_id, "command": req.command, "agent_id": req.agent_id}
        self._broker.publish({"type": "job", "state": "started", "cmdline": f"aegis {shown}", **meta})
        out = io.StringIO()
        err = _LineStream(lambda line: self._broker.publish({"type": "log", "line": line, **meta}))
        started = time.monotonic()
        code = 1
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = self._invoke(argv)
        except Exception as exc:  # report, never hide: the tab shows the failure and the server keeps running
            self._broker.publish(
                {"type": "log", "line": f"internal error: {type(exc).__name__}: {exc}", **meta}
            )
            code = 70
        finally:
            err.flush()
            text = out.getvalue()
            payload: Any = None
            if text.strip():
                try:
                    payload = json.loads(text)
                except ValueError:
                    for line in text.splitlines():
                        if line.strip():
                            self._broker.publish({"type": "log", "line": line.rstrip(), **meta})
            with self._lock:
                self._busy = None
            self._broker.publish(
                {
                    "type": "job",
                    "state": "finished",
                    "code": code,
                    "seconds": round(time.monotonic() - started, 2),
                    "result": payload,
                    **meta,
                }
            )


def invoke_cli(argv: list[str]) -> int:
    """Call the Typer app in-process and return its exit code.

    Standalone mode makes the command handle its own usage errors and finish with SystemExit, exactly as
    on a terminal, so the exit codes are the documented ones (docs/ERRORS-AND-LOGGING.md 1.5).
    """
    import typer

    from aegis.cli.main import app

    command = typer.main.get_command(app)
    try:
        command.main(args=argv, prog_name="aegis", standalone_mode=True)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else (0 if code is None else 1)
    return 0

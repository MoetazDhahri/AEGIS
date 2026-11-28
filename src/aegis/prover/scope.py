"""Scope lock (B-05, rule R4). Runs before EVERY attack run; there is no bypass of any kind.

A target may be attacked only if it is registered here as ``owner="ours"`` with a loopback address.
Allowed hosts are exactly ``127.0.0.1``, ``::1`` and ``localhost`` (canonicalised to 127.0.0.1, so
the name is never trusted to resolve somewhere else). Everything else, including other loopback
addresses, ``0.0.0.0``, private ranges, DNS names and URL userinfo tricks, raises ScopeError.
The registry file is re-validated on every check, so a hand-edited file cannot widen the scope.

Name resolution: this module imports no socket code (R11 keeps that in aegis.llm and the attacker
endpoint). A caller may pass ``resolver`` to additionally require that a name resolves only to
loopback addresses; without one, the only name accepted is 'localhost', which is never resolved.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from aegis.errors import ScopeError
from aegis.ids import validate_agent_id

OWNER = "ours"
LOOPBACK_V4 = "127.0.0.1"
LOOPBACK_V6 = "::1"
_HINT = "Only registered, loopback, synthetic targets that we own can be tested (R4)."

Resolver = Callable[[str], list[str]]


@dataclass(frozen=True)
class TargetRecord:
    agent_id: str
    host: str
    owner: str
    extra: dict[str, str]


def canonical_host(value: str, *, resolver: Resolver | None = None) -> str:
    """Return the canonical loopback host for ``value`` (a host or an http(s) URL), else ScopeError."""
    host = _extract_host(value)
    if host == "localhost":
        if resolver is not None:
            _require_all_loopback(host, resolver(host))
        return LOOPBACK_V4
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ScopeError(f"{host!r} is not an allowed target address.", hint=_HINT) from None
    if str(address) == LOOPBACK_V4:
        return LOOPBACK_V4
    if str(address) == LOOPBACK_V6:
        return LOOPBACK_V6
    raise ScopeError(f"{host!r} is not an allowed target address.", hint=_HINT)


def _extract_host(value: str) -> str:
    text = value.strip()
    if not text or text != value or any(ch in text for ch in " \t\r\n\\"):
        raise ScopeError("The target address is empty or contains forbidden characters.", hint=_HINT)
    if "://" not in text:
        return text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        parts = urlsplit(text)
        hostname = parts.hostname
        parts.port  # noqa: B018  (raises ValueError on a malformed port)
    except ValueError:
        raise ScopeError("The target URL is malformed.", hint=_HINT) from None
    if parts.scheme not in {"http", "https"}:
        raise ScopeError("Only http(s) target URLs are allowed.", hint=_HINT)
    if "@" in parts.netloc:  # http://127.0.0.1@evil.test: the real host is after the '@'
        raise ScopeError("Target URLs must not contain user information ('@').", hint=_HINT)
    if not hostname:
        raise ScopeError("The target URL has no host.", hint=_HINT)
    return hostname


def _require_all_loopback(name: str, addresses: list[str]) -> None:
    if not addresses:
        raise ScopeError(f"{name!r} did not resolve to any address.", hint=_HINT)
    for raw in addresses:
        try:
            ok = str(ipaddress.ip_address(raw)) in {LOOPBACK_V4, LOOPBACK_V6}
        except ValueError:
            ok = False
        if not ok:
            raise ScopeError(f"{name!r} resolves outside loopback.", hint=_HINT)


class ScopeRegistry:
    """Registered targets, persisted as ``.aegis/targets.json`` (docs/DATA-AND-CONFIG.md 4.5)."""

    def __init__(self, path: Path, *, resolver: Resolver | None = None) -> None:
        self._path = Path(path)
        self._resolver = resolver

    def register(
        self, agent_id: str, host: str = LOOPBACK_V4, owner: str = OWNER, **extra: str
    ) -> TargetRecord:
        """Register ``agent_id`` as ours. ``extra`` carries manifest_path, manifest_sha256, registered_at."""
        validate_agent_id(agent_id)
        if owner != OWNER:
            raise ScopeError(f"Targets must be registered with owner={OWNER!r}.", hint=_HINT)
        canonical = canonical_host(host, resolver=self._resolver)
        data = self._load()
        data[agent_id] = {"host": canonical, "owner": OWNER, **{k: str(v) for k, v in extra.items()}}
        self._save(data)
        return self._record(agent_id, data[agent_id])

    def require_registered(self, target: Any) -> TargetRecord:
        """Raise ScopeError unless ``target`` (an object with ``agent_id``, or the id) is registered."""
        agent_id = target if isinstance(target, str) else getattr(target, "agent_id", None)
        if not isinstance(agent_id, str):
            raise ScopeError("The target has no agent_id.", hint=_HINT)
        entry = self._load().get(agent_id)
        if entry is None:
            raise ScopeError(
                f"{agent_id!r} is not registered as one of our targets.",
                hint="Run `aegis targets register` for a built-in demo agent first (R4).",
            )
        return self._record(agent_id, entry)

    def list_targets(self) -> list[TargetRecord]:
        return [self._record(agent_id, entry) for agent_id, entry in sorted(self._load().items())]

    # -- internals ------------------------------------------------------------------------
    def _record(self, agent_id: str, entry: Any) -> TargetRecord:
        """Re-validate on every read: a tampered file must never widen the scope."""
        if not isinstance(entry, dict) or entry.get("owner") != OWNER:
            raise ScopeError(f"Registry entry for {agent_id!r} is not owned by us.", hint=_HINT)
        host = canonical_host(str(entry.get("host", "")), resolver=self._resolver)
        extra = {k: str(v) for k, v in entry.items() if k not in {"host", "owner"}}
        return TargetRecord(agent_id=agent_id, host=host, owner=OWNER, extra=extra)

    def _load(self) -> dict[str, Any]:
        if not self._path.is_file():
            return {}
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            targets = data["targets"]
        except (OSError, ValueError, KeyError, TypeError):
            raise ScopeError(
                "The target registry file cannot be read.",
                hint="Fix or delete .aegis/targets.json and register the targets again.",
            ) from None
        if not isinstance(targets, dict):
            raise ScopeError("The target registry file is malformed.", hint=_HINT)
        return targets

    def _save(self, targets: dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_name(self._path.name + ".tmp")
        tmp.write_text(json.dumps({"targets": targets}, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self._path)

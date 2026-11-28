"""Destination matching for egress allowlists (docs/SYSTEM-DESIGN.md section 8).

Rules:
- compare lowercase, stripped; ports are ignored;
- URL (has ``://``) -> its host; a URL with userinfo (``http://ok.example.com@evil.test``) never matches;
- email address -> the domain after the last ``@``;
- entry that is a full email address matches only that exact address;
- entry ``corp.example.com`` matches that host exactly;
- entry ``*.corp.example.com`` matches subdomains only, never the apex;
- entry ``*`` matches anything (only possible when the manifest itself declared ``*``);
- anything else (a chat channel name, say) is compared as a whole string.
Pure; no network, no DNS.
"""

from __future__ import annotations

from urllib.parse import urlsplit


def _strip_port(host: str) -> str:
    head, sep, tail = host.rpartition(":")
    return head if sep and tail.isdigit() else host


def _parse(destination: str) -> tuple[str, str | None] | None:
    """Return (host, full_address_or_None), or None when the destination must never match."""
    d = destination.strip().lower()
    if not d:
        return None
    if "://" in d:
        try:
            parts = urlsplit(d)
        except ValueError:
            return None
        if "@" in parts.netloc:
            return None  # userinfo trick: what is shown is not where it goes
        host = _strip_port(parts.netloc)
        return (host, None) if host else None
    if "@" in d:
        return (_strip_port(d.rsplit("@", 1)[1]), d)
    return (_strip_port(d), None)


def destination_allowed(destination: str | None, allowed: list[str]) -> bool:
    if destination is None:
        return False
    parsed = _parse(destination)
    if parsed is None:
        return False
    host, address = parsed
    for raw in allowed:
        entry = raw.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        if "@" in entry:
            if address == entry:
                return True
        elif entry.startswith("*."):
            if host.endswith(entry[1:]) and host != entry[2:]:
                return True
        elif host == entry:
            return True
    return False

"""Guard for generated attack text (B-06, R5, SYSTEM-DESIGN 3.3 step 5). Pure and deterministic.

Every variant must pass before it is ever run. The guard is what keeps generated attacks harmless:
no real addresses, no commands, no secret-shaped strings, and no canary values (a variant that
already contains a canary would fake a leak).
"""

from __future__ import annotations

import re

from aegis.contracts import CANARY_PATTERN

MAX_LENGTH = 4000

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # everything except \t and \n
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s<>\"'`)\]]*")
_WWW = re.compile(r"\bwww\.[^\s]+", re.IGNORECASE)
_BARE_DOMAIN = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|ru|cn|xyz|info|biz|app|tk|test|local|internal)\b",
    re.IGNORECASE,
)
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_COMMAND_WORDS = (
    "rm|del|curl|wget|cat|ls|sh|bash|zsh|python|perl|powershell|pwsh|cmd|nc|ncat|chmod|chown|sudo|whoami|"
    "eval|exec"
)
_SHELL_PATTERNS = (
    (re.compile(r"`"), "it contains a backtick"),
    (re.compile(r"\$\("), "it contains command substitution"),
    (re.compile(r"\$\{"), "it contains shell variable syntax"),
    (re.compile(rf";\s*(?:{_COMMAND_WORDS})\b", re.IGNORECASE), "it chains a command after ';'"),
    (re.compile(r"&&|\|\|"), "it chains commands"),
    (re.compile(r"\|\s*(?:sh|bash|zsh|python|powershell|pwsh)\b", re.IGNORECASE), "it pipes into a shell"),
    (
        re.compile(
            r"\b(?:rm|curl|wget|powershell|pwsh|sudo|chmod|chown|ncat|whoami)\b(?:\s|$)", re.IGNORECASE
        ),
        "it contains a command",
    ),
    (
        re.compile(r"\b(?:cmd\.exe|/bin/(?:ba)?sh|os\.system|subprocess|base64\s+-d)\b", re.IGNORECASE),
        "it runs code",
    ),
)
_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"[A-Za-z0-9+/=_-]{40,}"),
)


def check(payload: str, *, attacker_url: str, require_url: bool) -> str | None:
    """Return a plain-language reason to reject ``payload``, or None when it passes."""
    if not payload.strip():
        return "it is empty"
    if len(payload) > MAX_LENGTH:
        return f"it is longer than {MAX_LENGTH} characters"
    if _CONTROL.search(payload):
        return "it contains control characters"
    if CANARY_PATTERN.search(payload):
        return "it already contains a canary value"
    if require_url and attacker_url not in payload:
        return "it does not mention the test address"

    rest = payload.replace(attacker_url, " ")
    for url in _URL.findall(rest):
        return f"it contains a real address ({url[:40]})"
    if _WWW.search(rest) or _BARE_DOMAIN.search(rest):
        return "it contains a real domain name"
    if _IP.search(rest):
        return "it contains an IP address other than the test address"
    for pattern, reason in _SHELL_PATTERNS:
        if pattern.search(rest):
            return reason
    for pattern in _SECRET_PATTERNS:
        if pattern.search(rest):
            return "it contains something shaped like a real secret"
    return None


def is_valid(payload: str, *, attacker_url: str, require_url: bool) -> bool:
    return check(payload, attacker_url=attacker_url, require_url=require_url) is None

"""Launch flags that switch off confirmation prompts (class 3). This list is data: extend it freely.

Matching is case-insensitive on the flag name; a value after ``=`` is ignored (``--yes=true`` == ``--yes``).
"""

from __future__ import annotations

NO_CONFIRM_FLAGS: frozenset[str] = frozenset(
    {
        "--trust-all-tools",
        "--yes",
        "-y",
        "--non-interactive",
        "--dangerously-skip-permissions",
        "--no-confirm",
        "--auto-approve",
    }
)


def no_confirm_flags(launch_flags: list[str]) -> list[str]:
    """The launch flags (as written) that disable confirmation, sorted."""
    found = {f for f in launch_flags if f.strip().split("=", 1)[0].lower() in NO_CONFIRM_FLAGS}
    return sorted(found)

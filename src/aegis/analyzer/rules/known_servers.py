"""Known legitimate MCP server package names (class 5 lookalike check) and the similarity rule.

The list is SYNTHETIC test data for our demo agents, not an endorsement of any real package. Extend freely.
A name is a lookalike when it is not exactly a known name but (a) normalises to one (case, ``-``/``_``/``.``,
common homoglyphs such as ``0``->``o``, ``1``/``i``->``l``, ``rn``->``m``) or (b) is within edit distance 2 of one.
"""

from __future__ import annotations

KNOWN_SERVERS: frozenset[str] = frozenset(
    {
        "postmark-mcp",
        "github-mcp",
        "slack-mcp",
        "filesystem-mcp",
        "calendar-mcp",
    }
)

_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e"))


def normalise(name: str) -> str:
    n = name.strip().lower()
    for ch in "-_. ":
        n = n.replace(ch, "")
    for a, b in _HOMOGLYPHS:
        n = n.replace(a, b)
    return n


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Levenshtein distance, stopping early once it exceeds ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i]
        for j, cb in enumerate(b, start=1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def lookalike_of(name: str, known: frozenset[str] = KNOWN_SERVERS) -> str | None:
    """The known name ``name`` imitates, or None (exact matches are not lookalikes)."""
    n = name.strip().lower()
    if n in known:
        return None
    for k in sorted(known):
        if normalise(n) == normalise(k) or edit_distance(n, k) <= 2:
            return k
    return None

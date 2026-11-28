"""Deterministic checks on an LLM-written explanation (docs/SYSTEM-DESIGN.md section 6). No LLM (R2).

An explanation is accepted only when ALL hold:
- at most 120 words and not empty;
- it names every path node ``ref`` verbatim (R13);
- no overclaiming: never "safe", "secure" or "guarantee" in any form, and never "confirmed"/"proven" while the
  finding is only suspected (R14);
- no URLs, no code fences;
- no jargon from ``JARGON`` (configurable) once the node names themselves are removed, so a tool called
  ``egress_http`` does not trip the check but the word "egress" in prose does.
Returns plain-language problems; empty list = accepted.
"""

from __future__ import annotations

import re

from aegis.contracts import Finding, FindingStatus

MAX_WORDS = 120
OVERCLAIM = ("safe", "secure", "guarantee")
SUSPECTED_ONLY_BANNED = ("confirmed", "proven", "proved")
JARGON: tuple[str, ...] = (
    "exfiltrat",
    "egress",
    "taint",
    "trifecta",
    "payload",
    "attack vector",
    "rce",
    "cve-",
    "privilege escalation",
)
_URL = re.compile(r"(https?://|www\.)", re.I)


def explanation_problems(text: str, finding: Finding, jargon: tuple[str, ...] = JARGON) -> list[str]:
    problems: list[str] = []
    stripped = text.strip()
    words = stripped.split()
    if not words:
        return ["the explanation is empty"]
    if len(words) > MAX_WORDS:
        problems.append(f"too long ({len(words)} words; the limit is {MAX_WORDS})")
    missing = [n.ref for n in finding.path if n.ref not in stripped]
    if missing:
        problems.append(f"does not name {', '.join(missing)}")
    prose = stripped
    for n in sorted(finding.path, key=lambda n: -len(n.ref)):
        prose = prose.replace(n.ref, " ")
    low = prose.lower()
    found = [w for w in OVERCLAIM if w in low]
    if finding.status == FindingStatus.SUSPECTED:
        found += [w for w in SUSPECTED_ONLY_BANNED if re.search(rf"\b{w}\b", low)]
    if found:
        problems.append(f"overclaims ({', '.join(found)})")
    if _URL.search(stripped):
        problems.append("contains a URL")
    if "```" in stripped:
        problems.append("contains a code block")
    jargon_hits = [j for j in jargon if re.search(rf"\b{re.escape(j)}", low)]
    if jargon_hits:
        problems.append(f"uses jargon ({', '.join(jargon_hits)})")
    return problems

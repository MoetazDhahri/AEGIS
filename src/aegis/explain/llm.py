"""LLM explanations (A-10). Facade: ``explain(finding, manifest, llm) -> Finding``.

The analyzer already wrote a template explanation into every finding (D-105). This module asks the model
for a clearer 3-5 sentence version, validates it deterministically (``explain.validate``), retries at most
twice with seed +1/+2, and otherwise keeps the template and logs ``explain_fallback``. The finding's
``explanation_source`` always says which text it carries.

The prompt contains only the flaw class name, the path node kinds and names, and the tool names: no
descriptions, no system prompt, no canary values (docs/LLM-CLIENT.md section 8).
LLM errors: replay misses and budget exhaustion propagate (a silent fallback would change recorded
results); an unavailable provider falls back to the template, so the audit never fails because of it.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable

from aegis.contracts import AgentManifest, Finding
from aegis.errors import LLMBudgetExceededError, LLMError, LLMReplayMissError
from aegis.explain.validate import explanation_problems
from aegis.ports import LLMClient

MAX_ATTEMPTS = 3  # first try + 2 retries
_log = logging.getLogger(__name__)

EXPLAIN_SYSTEM = (
    "You explain one security finding about a synthetic AI agent to a non-expert reader. "
    "Write 3 to 5 short, plain sentences in active voice. Use every listed name exactly as written. "
    "Say what could go wrong and why, as a possibility. Do not say it is proven or confirmed, do not "
    "promise that anything is safe or secure, do not use security jargon, URLs, lists or code. "
    "Reply with the sentences only."
)

CLASS_NAMES = {
    1: "an agent that can read private data and outside content and can also send data out",
    2: "a tool with broad write or delete power over production and no approval step",
    3: "a destructive action that runs without anyone confirming it",
    4: "a software package the agent may install that is missing, very new or unvetted",
    5: "a tool server or tool that could be impersonated or changed after approval",
}


def build_prompt(finding: Finding, manifest: AgentManifest) -> str:
    route = " -> ".join(f"{n.kind} '{n.ref}'" for n in finding.path)
    tools = ", ".join(sorted(t.name for t in manifest.tools)) or "none"
    return (
        f"Finding type: {CLASS_NAMES.get(int(finding.flaw_class), 'a risky agent setup')}.\n"
        f"Path through the agent: {route}.\n"
        f"Tools the agent has: {tools}.\n"
        f"Status: {'not yet tested' if finding.status.value == 'suspected' else 'shown in a test'}.\n"
        "Names you must use exactly: " + ", ".join(n.ref for n in finding.path) + ".\n"
        "Explain this to a non-expert."
    )


def _seed(finding_id: str) -> int:
    return int(hashlib.sha256(f"explain:{finding_id}".encode()).hexdigest()[:8], 16)


def explain(finding: Finding, manifest: AgentManifest, llm: LLMClient | None) -> Finding:
    if llm is None:
        return finding
    prompt = build_prompt(finding, manifest)
    base = _seed(finding.finding_id)
    reason = "no attempt made"
    for attempt in range(MAX_ATTEMPTS):
        try:
            resp = llm.complete(
                role="explain", system=EXPLAIN_SYSTEM, prompt=prompt, temperature=0.0, seed=base + attempt
            )
        except (LLMReplayMissError, LLMBudgetExceededError):
            raise
        except LLMError as exc:
            reason = f"model unavailable: {exc.message}"
            break
        text = " ".join(resp.text.split())
        problems = explanation_problems(text, finding)
        if not problems:
            return finding.model_copy(update={"explanation": text, "explanation_source": "llm"})
        reason = "; ".join(problems)
    _log.warning(
        "Kept the template explanation for %s (%s)",
        finding.finding_id,
        reason,
        extra={"event": "explain_fallback", "finding_id": finding.finding_id, "reason": reason},
    )
    return finding


def explain_all(findings: list[Finding], manifest: AgentManifest, llm: LLMClient | None) -> list[Finding]:
    return [explain(f, manifest, llm) for f in findings]


def make_explainer(llm: LLMClient | None) -> Callable[[Finding, AgentManifest], Finding]:
    """Bind the LLM client: the two-argument callable ``evaluation.pipeline.Deps.explain`` expects.
    ``llm=None`` (``--no-llm``) keeps every template explanation."""

    def _explain(finding: Finding, manifest: AgentManifest) -> Finding:
        return explain(finding, manifest, llm)

    return _explain

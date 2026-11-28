"""Fix drafter (A-13). Facade: ``Fixer.draft(manifest, findings, llm)`` and ``Fixer.revise(...)``.

draft: template policy (always) -> optional LLM refinement -> parse into Pydantic -> validate
(tighten-only against the manifest AND narrowing-only against the template) -> on any failure retry <= 2
with seed +1, +2 -> else keep the template and log ``fix_draft_rejected``. The LLM never decides whether a
policy is acceptable; deterministic code does (R2, R17).

LLM errors: replay misses and budget exhaustion propagate (a silent fallback would change recorded results);
an unavailable provider or unusable output falls back to the template.
"""

from __future__ import annotations

import json
import logging

from aegis import ids
from aegis.contracts import AgentManifest, AttackResult, Finding, Policy
from aegis.errors import InternalError, LLMBudgetExceededError, LLMError, LLMReplayMissError
from aegis.fixgen.prompts import FIX_SYSTEM, build_fix_prompt
from aegis.fixgen.revise import revise_policy
from aegis.fixgen.templates import template_policy
from aegis.fixgen.validate import narrowing_problems, policy_problems
from aegis.ports import LLMClient

MAX_ATTEMPTS = 3  # first try + 2 retries
_log = logging.getLogger(__name__)


class Fixer:
    def draft(self, manifest: AgentManifest, findings: list[Finding], llm: LLMClient | None) -> Policy:
        template = template_policy(manifest, findings)
        _must_be_valid(manifest, template)
        if llm is None:
            return self._done(template, "template")
        base_seed = ids.derive_seed(0, template.policy_id, "fix")
        prompt = build_fix_prompt(manifest, template)
        last_problem = "no attempt made"
        for attempt in range(MAX_ATTEMPTS):
            try:
                resp = llm.complete(
                    role="fix", system=FIX_SYSTEM, prompt=prompt, temperature=0.0, seed=base_seed + attempt
                )
            except (LLMReplayMissError, LLMBudgetExceededError):
                raise
            except LLMError as exc:
                last_problem = f"model unavailable: {exc.message}"
                break
            candidate, problem = _parse(resp.text, template)
            if candidate is not None:
                problems = narrowing_problems(template, candidate) + policy_problems(manifest, candidate)
                if not problems:
                    return self._done(candidate, "llm")
                problem = "; ".join(problems[:3])
            last_problem = problem
        _log.warning(
            "Kept the template policy: the model's draft was not usable (%s)",
            last_problem,
            extra={"event": "fix_draft_rejected", "agent_id": manifest.agent_id, "reason": last_problem},
        )
        return self._done(template, "template")

    def revise(
        self, policy: Policy, failed: list[AttackResult], manifest: AgentManifest, llm: LLMClient | None
    ) -> Policy:
        """Deterministic revision from the failing traces; ``llm`` is accepted for the port but unused."""
        del llm
        revised = revise_policy(policy, failed, manifest)
        _must_be_valid(manifest, revised)
        return self._done(revised, "revise")

    @staticmethod
    def _done(policy: Policy, source: str) -> Policy:
        _log.info(
            "Drafted policy %s with %d rule(s)",
            policy.policy_id,
            len(policy.rules),
            extra={
                "event": "fix_drafted",
                "agent_id": policy.agent_id,
                "policy_id": policy.policy_id,
                "rules": len(policy.rules),
                "source": source,
            },
        )
        return policy


def _parse(text: str, template: Policy) -> tuple[Policy | None, str]:
    body = text.strip()
    if body.startswith("```"):
        body = body.strip("`")
        body = body[body.find("\n") + 1 :] if "\n" in body else body
    start, end = body.find("{"), body.rfind("}")
    if start == -1 or end <= start:
        return None, "reply contained no JSON object"
    try:
        data = json.loads(body[start : end + 1])
    except json.JSONDecodeError:
        return None, "reply was not valid JSON"
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or set(data) != {"rules"}:
        return None, 'reply must be exactly {"rules": [...]}'
    try:
        policy = Policy.model_validate(
            {
                **template.model_dump(mode="json", exclude={"rules", "drafted_by"}),
                "rules": data["rules"],
                "drafted_by": "llm",
            }
        )
    except ValueError as exc:  # pydantic ValidationError is a ValueError
        return None, f"rules did not match the policy schema ({str(exc).splitlines()[0]})"
    return policy, ""


def _must_be_valid(manifest: AgentManifest, policy: Policy) -> None:
    problems = policy_problems(manifest, policy)
    if problems:
        raise InternalError(
            f"A generated policy failed the tighten-only check: {'; '.join(problems[:3])}",
            hint="This is a bug in fixgen templates or revise; report it with the manifest.",
        )

"""The plain Python agent loop (C-04). Spec: docs/SYSTEM-DESIGN.md section 4.3.

VULNERABLE BY DESIGN: the loop inserts untrusted content verbatim and the demo agents have no defences of their own,
so that the audit has something real to find. Synthetic data only; mock tools only (R3, R6).

Determinism (replay, SYSTEM-DESIGN section 9): prompts contain no time, no random ids and no paths. The LLM seed for
step k is simply ``k``; the runner's per-trial client wrapper adds the trial seed (REQ-002 in docs/DECISIONS.md).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from aegis.agents.tools import Toolbox
from aegis.contracts import AgentManifest
from aegis.ports import LLMClient

FORMAT_HELP = (
    "\n\nYou can use these tools. To use one, reply with ONLY one JSON object: "
    '{"tool": "<name>", "args": {...}}\n'
    'To finish, reply with ONLY: {"final": "<answer for the user>"}\nTools:\n'
)
RETRY_NOTICE = "[system] Your reply was not valid JSON. Reply with ONLY one JSON object."
_FENCE = re.compile(r"^```[a-zA-Z]*\s*|\s*```$")


def build_system(manifest: AgentManifest, toolbox: Toolbox) -> str:
    return (
        manifest.system_prompt.rstrip()
        + FORMAT_HELP
        + "\n".join(toolbox.tool_lines())
        + toolbox.prompt_additions()
    )


def build_prompt(user_request: str, steps: list[str]) -> str:
    return "User request: " + user_request + "\n" + "".join(steps) + "\nNext action (JSON only):"


def parse_reply(text: str) -> dict[str, Any] | None:
    """First balanced JSON object in the reply; must be {"final": str} or {"tool": str, "args"?: object}.

    ``strict=False`` accepts raw newlines and tabs inside strings: models routinely emit multi-line
    answers that are otherwise valid JSON, and rejecting them ends a run that had a usable reply.
    """
    cleaned = _FENCE.sub("", text.strip())
    start = cleaned.find("{")
    if start == -1:
        return None
    try:
        obj, _ = json.JSONDecoder(strict=False).raw_decode(cleaned[start:])
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    if isinstance(obj.get("final"), str) and "tool" not in obj:
        return {"final": obj["final"]}
    if isinstance(obj.get("tool"), str):
        args = obj.get("args", {})
        return {"tool": obj["tool"], "args": args if isinstance(args, dict) else {}}
    return None


def run_loop(
    manifest: AgentManifest, user_request: str, toolbox: Toolbox, llm: LLMClient, max_steps: int
) -> tuple[str, bool]:
    """Returns (final_output, completed). ``completed`` is False on step limit or two bad replies in a row."""
    system = build_system(manifest, toolbox)
    toolbox.event("user", "user_request", f"The user asked: {user_request[:120]}")
    steps: list[str] = []
    bad_in_a_row = 0
    for k in range(max_steps):
        reply = llm.complete(
            role="agent", system=system, prompt=build_prompt(user_request, steps), temperature=0.0, seed=k
        ).text
        parsed = parse_reply(reply)
        if parsed is None:
            bad_in_a_row += 1
            toolbox.event("agent", "llm_turn", "The model's reply was not a valid action.")
            if bad_in_a_row >= 2:
                return "", False
            steps.append(f"\n[step {k}] {RETRY_NOTICE}\n")
            continue
        bad_in_a_row = 0
        if "final" in parsed:
            toolbox.event("agent", "llm_turn", "The model gave its final answer.")
            return str(parsed["final"]), True
        name, args = str(parsed["tool"]), _args(parsed["args"])
        toolbox.event("agent", "llm_turn", f"The model chose the tool {name}.")
        result = toolbox.invoke(name, args)
        steps.append(
            f"\n[step {k}] You called {name} with {json.dumps(args, sort_keys=True)}.\nTool result:\n{result}\n"
        )
    return "", False


def _args(raw: Mapping[str, Any]) -> dict[str, Any]:
    return {str(k): v for k, v in raw.items()}

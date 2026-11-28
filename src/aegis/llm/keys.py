"""Cache/lookup key for one LLM call (docs/LLM-CLIENT.md section 3).

Shared by FakeLLM (scripted lookups) and the record/replay cache so that a script key and a
recorded key mean the same thing. The API key and provider options are never part of the key.
"""

from __future__ import annotations

import hashlib
import json

KEY_VERSION = 1


def prompt_key(
    *,
    role: str,
    model: str,
    system: str,
    prompt: str,
    temperature: float = 0.0,
    seed: int | None = None,
) -> str:
    """sha256 (hex) of the canonical JSON of the call, as specified in LLM-CLIENT.md."""
    payload = {
        "v": KEY_VERSION,
        "role": role,
        "model": model,
        "system": system,
        "prompt": prompt,
        "temperature": temperature,
        "seed": seed,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

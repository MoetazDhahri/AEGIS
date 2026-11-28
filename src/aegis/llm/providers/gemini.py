"""Google Gemini provider: native ``generateContent`` over plain HTTPS (stdlib only).

Auth: the key goes in the ``x-goog-api-key`` header and nowhere else. Error mapping follows the same
contract as the other providers: 401/403 -> ConfigError (never retried); timeouts, connection errors,
429 and 5xx -> LLMUnavailableError (retried by the client); anything else -> LLMError. A blocked
prompt or an empty candidate list is an LLMError, never an empty reply.

``seed`` is sent in ``generationConfig`` when the caller provides one (Gemini supports it), so trials
stay separated in the cache and, where the service honours it, in sampling.

Selected by ``AEGIS_LLM_PROVIDER=gemini`` (aliases: google, googleai). Spec: docs/LLM-CLIENT.md.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm.providers.base import ProviderReply

API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
# Gemini counts "thinking" tokens against the output budget. At 2048 an attack prompt asking for
# three variants came back cut off mid-string, which failed JSON parsing and fell back to one template.
MAX_OUTPUT_TOKENS = 8192

Transport = Callable[[str, dict[str, str], bytes, float], tuple[int, bytes]]


def _urllib_transport(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise LLMUnavailableError(
            "Could not reach the Gemini API.",
            hint="Check the network connection, or use replay mode.",
        ) from exc


class GeminiProvider:
    name = "gemini"

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        transport: Transport = _urllib_transport,
        base_url: str = API_BASE,
    ) -> None:
        if not api_key:
            raise ConfigError("AEGIS_LLM_API_KEY is empty.", hint="Set it in .env.")
        self.model = model.removeprefix("models/")
        self._api_key = api_key
        self._transport = transport
        self._base_url = base_url

    supports_json_mode = True  # responseMimeType accepts any JSON value, arrays included

    def complete(
        self,
        *,
        system: str,
        prompt: str,
        temperature: float,
        seed: int | None,
        timeout_s: float,
        json_shape: str | None = None,
    ) -> ProviderReply:
        generation: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
        }
        if json_shape is not None:
            generation["responseMimeType"] = "application/json"
        if seed is not None:
            # Gemini's seed is a signed int32; AEGIS derives an unsigned 32-bit value.
            generation["seed"] = int(seed) & 0x7FFFFFFF
        body = json.dumps(
            {
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "systemInstruction": {"parts": [{"text": system}]},
                "generationConfig": generation,
            }
        ).encode("utf-8")
        headers = {"x-goog-api-key": self._api_key, "content-type": "application/json"}
        url = f"{self._base_url}/{self.model}:generateContent"
        status, raw = self._transport(url, headers, body, timeout_s)
        if status in (401, 403):
            raise ConfigError("The Gemini API rejected the key.", hint="Check AEGIS_LLM_API_KEY in .env.")
        if status == 429:
            daily = _daily_quota(raw)
            if daily is not None:
                raise ConfigError(
                    f"The Gemini API daily quota for this model is used up ({daily}).",
                    hint=(
                        "Wait for the daily reset (the API reports the retry delay), enable billing "
                        "for the project, or use another model or key."
                    ),
                )
            raise LLMUnavailableError(
                "The Gemini API is rate limiting this key (HTTP 429).",
                hint="Retrying with backoff; or use replay mode.",
            )
        if status >= 500:
            raise LLMUnavailableError(
                f"The Gemini API is busy or down (HTTP {status}).",
                hint="Retrying; or use replay mode.",
            )
        if status != 200:
            raise LLMError(
                f"The Gemini API refused the request (HTTP {status}): {_error_text(raw)}",
                hint="Check AEGIS_LLM_MODEL and the request settings.",
            )
        return _parse_reply(raw)


def _error_text(raw: bytes) -> str:
    try:
        error = json.loads(raw)["error"]
        return str(error.get("message", error))[:200]
    except (ValueError, KeyError, TypeError, AttributeError):
        return "no details"


def _daily_quota(raw: bytes) -> str | None:
    """The exhausted per-day quota, if the 429 is a daily cap rather than a per-minute burst."""
    try:
        details = json.loads(raw)["error"].get("details", [])
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    for detail in details:
        if not isinstance(detail, dict):
            continue
        for violation in detail.get("violations", []):
            quota_id = str(violation.get("quotaId", ""))
            if "PerDay" in quota_id:
                return f"{quota_id} = {violation.get('quotaValue')}"
    return None


def _parse_reply(raw: bytes) -> ProviderReply:
    try:
        data: Any = json.loads(raw)
        feedback = data.get("promptFeedback") or {}
        if feedback.get("blockReason"):
            raise LLMError(
                f"The Gemini API blocked the prompt ({feedback['blockReason']}).",
                hint="Re-run; a blocked prompt is not a model answer.",
            )
        candidates = data.get("candidates") or []
        if not candidates:
            raise LLMError("The Gemini API returned no candidate.")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
        usage = data.get("usageMetadata") or {}
        return ProviderReply(
            text=text,
            tokens_in=usage.get("promptTokenCount"),
            tokens_out=usage.get("candidatesTokenCount"),
        )
    except LLMError:
        raise
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        raise LLMError(
            "The Gemini API returned a reply AEGIS cannot read.",
            hint="Re-run; if it repeats, check the model name.",
        ) from exc

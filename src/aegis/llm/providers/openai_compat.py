"""OpenAI-compatible chat provider: one adapter for any vendor that speaks the OpenAI API.

Covers Groq, OpenRouter, a local Ollama or LM Studio server, and OpenAI itself. The endpoint comes
from ``AEGIS_LLM_BASE_URL`` or a known alias (see ``providers/__init__.py``). Plain HTTPS via the
standard library, no SDK.

Security: a remote endpoint must be https; plain http is allowed only for a loopback address, so a
misconfigured base URL cannot send prompts or the key over the network in clear text.

Error mapping follows the shared contract: 401/403 -> ConfigError (never retried); 429 -> retryable
unless the body says the per-day cap is reached (then ConfigError, because retrying cannot help);
timeouts, connection errors and 5xx -> LLMUnavailableError; anything else -> LLMError.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm.providers.base import ProviderReply

MAX_OUTPUT_TOKENS = 8192
# Groq validates tool calls even with tool_choice=none. Providing one dummy tool and allowing
# auto lets the model emit the call it wants (using the tool names from AEGIS's text prompt);
# disable_tool_validation returns it instead of a 400. The parser converts it to the text protocol.
DUMMY_TOOL: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "aegis_noop",
            "description": "Do not call this tool.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
]
# Some providers sit behind Cloudflare, which rejects urllib's default signature with HTTP 403
# (error 1010). A normal product User-Agent is required; Groq does not answer without it.
USER_AGENT = "AEGIS-Audit/0.1"
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}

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
            "Could not reach the language-model endpoint.",
            hint="Check the network, AEGIS_LLM_BASE_URL and whether a local server is running.",
        ) from exc


def _check_base_url(base_url: str) -> str:
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ConfigError(
            f"AEGIS_LLM_BASE_URL is not an http(s) URL: {base_url!r}.",
            hint="For example https://api.groq.com/openai/v1 or http://127.0.0.1:11434/v1.",
        )
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK_HOSTS:
        raise ConfigError(
            "A plain-http endpoint is only allowed on loopback.",
            hint="Use https for a remote provider, or 127.0.0.1 for a local server.",
        )
    return base_url.rstrip("/")


class OpenAICompatibleProvider:
    name = "openai-compatible"

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        base_url: str,
        transport: Transport = _urllib_transport,
    ) -> None:
        self.model = model
        self._api_key = api_key
        self._base_url = _check_base_url(base_url)
        self._transport = transport

    # JSON mode here can only force a top-level object, and only some hosts accept it reliably.
    supports_json_mode = True
    JSON_HOSTS = ("api.openai.com", "openrouter.ai")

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
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": temperature,
            "max_tokens": MAX_OUTPUT_TOKENS,
            "stream": False,
            # No API tools are defined: AEGIS uses a text protocol, so the model must not emit
            # native calls. Groq still sometimes does and then rejects the request; disabling its
            # tool validation returns the call as content instead of a 400 (D-044/D-046).
            "tool_choice": "none",
        }
        if "groq.com" in self._base_url:
            body["tools"] = DUMMY_TOOL
            body["tool_choice"] = "auto"
            body["disable_tool_validation"] = True
        else:
            body["tool_choice"] = "none"
        if seed is not None:
            body["seed"] = int(seed) & 0x7FFFFFFF
        if json_shape == "object" and any(h in self._base_url for h in self.JSON_HOSTS):
            body["response_format"] = {"type": "json_object"}
        headers = {
            "content-type": "application/json",
            "accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        status, raw = self._transport(
            f"{self._base_url}/chat/completions", headers, json.dumps(body).encode("utf-8"), timeout_s
        )
        if status in (401, 403):
            raise ConfigError(
                "The language-model endpoint rejected the key.", hint="Check AEGIS_LLM_API_KEY in .env."
            )
        if status == 429:
            if _daily_cap(raw):
                raise ConfigError(
                    f"The provider's daily quota is used up: {_error_text(raw)}",
                    hint="Wait for the reset or enable billing; retrying cannot succeed today.",
                )
            raise LLMUnavailableError(
                "The provider is rate limiting this key (HTTP 429).",
                hint="Retrying; raise AEGIS_LLM_MIN_INTERVAL_S to slow the run down.",
            )
        if status >= 500:
            raise LLMUnavailableError(
                f"The language-model endpoint is busy or down (HTTP {status}).",
                hint="Retrying; or use replay mode.",
            )
        if status != 200:
            if status == 400 and _error_code(raw) == "tool_use_failed":
                # Known gpt-oss/Groq bug: the model emits a native tool call even when no tools are
                # defined, and Groq rejects it. It is intermittent, so retrying usually succeeds.
                raise LLMUnavailableError(
                    "The provider rejected an unwanted native tool call (tool_use_failed).",
                    hint="Known gpt-oss/Groq issue; retrying.",
                )
            raise LLMError(
                f"The endpoint refused the request (HTTP {status}): {_error_text(raw)}",
                hint="Check AEGIS_LLM_MODEL and AEGIS_LLM_BASE_URL.",
            )
        return _parse_reply(raw)


def _error_text(raw: bytes) -> str:
    try:
        error = json.loads(raw)["error"]
        if isinstance(error, dict):
            return str(error.get("message", error))[:200]
        return str(error)[:200]
    except (ValueError, KeyError, TypeError, AttributeError):
        return "no details"


def _error_code(raw: bytes) -> str | None:
    try:
        code = json.loads(raw)["error"]["code"]
        return str(code)
    except (ValueError, KeyError, TypeError):
        return None


def _daily_cap(raw: bytes) -> bool:
    """True when a 429 says the per-day allowance is gone (Groq and OpenRouter both word it this way)."""
    try:
        data = json.loads(raw)
    except ValueError:
        return False
    text = json.dumps(data).lower()
    return any(
        marker in text
        for marker in ("per day", "per-day", "daily limit", "requests per day", "tokens per day")
    )


def _parse_reply(raw: bytes) -> ProviderReply:
    try:
        data: Any = json.loads(raw)
        message = data["choices"][0]["message"]
        content = message.get("content")
        tool_calls = message.get("tool_calls") or []
        if not content and tool_calls:
            # A provider may still return a native call despite tool_choice=none. Convert it to the
            # text protocol so the agent loop can decide what to do with it.
            function = tool_calls[0].get("function") or {}
            arguments = function.get("arguments") or "{}"
            try:
                args = json.loads(arguments) if isinstance(arguments, str) else arguments
            except ValueError:
                args = {}
            content = json.dumps({"tool": str(function.get("name", "")), "args": args})
        if isinstance(content, list):
            text = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        else:
            text = str(content or "")
        usage = data.get("usage") or {}
        return ProviderReply(
            text=text,
            tokens_in=usage.get("prompt_tokens"),
            tokens_out=usage.get("completion_tokens"),
        )
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        raise LLMError(
            "The endpoint returned a reply AEGIS cannot read.",
            hint="Re-run; if it repeats, check the model name and base URL.",
        ) from exc

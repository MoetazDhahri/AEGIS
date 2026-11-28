"""Anthropic Messages API provider (D-001). Plain HTTPS via the standard library: no SDK dependency.

Error mapping (docs/LLM-CLIENT.md section 5): 401/403 -> ConfigError (never retried);
timeouts, connection errors, 429 and 5xx -> LLMUnavailableError (retried by the client);
any other HTTP error -> LLMError. The API key is only ever placed in a request header and never
appears in an exception message or log line.

The API has no seed parameter: ``seed`` is not sent. It still separates cache entries (keys.py),
so N trials of the same prompt are recorded separately; live responses may differ between them.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm.providers.base import ProviderReply

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
MAX_OUTPUT_TOKENS = 2048

# (url, headers, body, timeout_s) -> (status, response bytes). Injectable so tests never touch the network.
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
            "Could not reach the Anthropic API.",
            hint="Check the network connection, or use replay mode.",
        ) from exc


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        *,
        model: str,
        api_key: str,
        transport: Transport = _urllib_transport,
        url: str = API_URL,
    ) -> None:
        if not api_key:
            raise ConfigError("AEGIS_LLM_API_KEY is empty.", hint="Set it in .env.")
        self.model = model
        self._api_key = api_key
        self._transport = transport
        self._url = url

    def complete(
        self, *, system: str, prompt: str, temperature: float, seed: int | None, timeout_s: float
    ) -> ProviderReply:
        body = json.dumps(
            {
                "model": self.model,
                "max_tokens": MAX_OUTPUT_TOKENS,
                "temperature": temperature,
                "system": system,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        }
        status, raw = self._transport(self._url, headers, body, timeout_s)
        if status in (401, 403):
            raise ConfigError("The Anthropic API rejected the key.", hint="Check AEGIS_LLM_API_KEY in .env.")
        if status == 429 or status >= 500:
            raise LLMUnavailableError(
                f"The Anthropic API is busy or down (HTTP {status}).",
                hint="Retrying; or use replay mode.",
            )
        if status != 200:
            raise LLMError(
                f"The Anthropic API refused the request (HTTP {status}): {_error_text(raw)}",
                hint="Check AEGIS_LLM_MODEL and the request settings.",
            )
        return _parse_reply(raw)


def _error_text(raw: bytes) -> str:
    try:
        data = json.loads(raw)
        return str(data["error"]["message"])[:200]
    except (ValueError, KeyError, TypeError):
        return "no details"


def _parse_reply(raw: bytes) -> ProviderReply:
    try:
        data: Any = json.loads(raw)
        text = "".join(block["text"] for block in data["content"] if block.get("type") == "text")
        usage = data.get("usage") or {}
        return ProviderReply(
            text=text,
            tokens_in=usage.get("input_tokens"),
            tokens_out=usage.get("output_tokens"),
        )
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise LLMError(
            "The Anthropic API returned a reply AEGIS cannot read.",
            hint="Re-run; if it repeats, check the model name.",
        ) from exc

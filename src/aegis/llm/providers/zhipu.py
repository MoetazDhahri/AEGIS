"""Zhipu AI / BigModel (GLM) provider: OpenAI-compatible chat completions over plain HTTPS.

Stdlib only (no SDK), same contract as the Anthropic provider: 401/403 -> ConfigError (never retried);
timeouts, connection errors, 429 and 5xx -> LLMUnavailableError (retried by the client); anything else
-> LLMError. The API key only ever appears in the Authorization header, never in a message or a log.

The GLM chat endpoint has no standard ``seed`` parameter, so ``seed`` is not sent; it still separates
cache entries (llm/keys.py), so N trials of the same prompt are recorded separately.

Selected by ``AEGIS_LLM_PROVIDER=zhipu`` (aliases: bigmodel, glm). Spec: docs/LLM-CLIENT.md.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from aegis.errors import ConfigError, LLMError, LLMUnavailableError
from aegis.llm.providers.base import ProviderReply

API_URL = "https://open.bigmodel.cn/api/paas/v4/chat/completions"
# GLM-4.5 models spend output tokens on reasoning before the answer; 2048 truncated JSON replies.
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
            "Could not reach the Zhipu AI API.",
            hint="Check the network connection, or use replay mode.",
        ) from exc


class ZhipuProvider:
    name = "zhipu"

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
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "temperature": temperature,
                "max_tokens": MAX_OUTPUT_TOKENS,
                "stream": False,
                # GLM-4.5 reasons before answering; AEGIS only needs a short JSON line. Disabling it
                # cut a trivial call from 14.4 s to 5.2 s and 104 to 10 output tokens.
                "thinking": {"type": "disabled"},
            }
        ).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "content-type": "application/json",
            "accept": "application/json",
        }
        status, raw = self._transport(self._url, headers, body, timeout_s)
        if status in (401, 403):
            raise ConfigError("The Zhipu AI API rejected the key.", hint="Check AEGIS_LLM_API_KEY in .env.")
        if status == 402:
            raise ConfigError(
                "The Zhipu AI account cannot pay for this request.",
                hint="Top up the account, or use AEGIS_LLM_MODE=replay.",
            )
        if status == 429:
            # Zhipu returns HTTP 429 for a business quota error too: code 1113 means "no balance or
            # usable resource package". Retrying that forever would hide the real cause.
            if _error_code(raw) == "1113":
                raise ConfigError(
                    "The Zhipu AI account has no balance or usable quota (code 1113).",
                    hint="Top up the account, or use AEGIS_LLM_MODE=replay with an existing recording.",
                )
            raise LLMUnavailableError(
                "The Zhipu AI API is rate limiting this key (HTTP 429).",
                hint="Retrying; or use replay mode.",
            )
        if status >= 500:
            raise LLMUnavailableError(
                f"The Zhipu AI API is busy or down (HTTP {status}).",
                hint="Retrying; or use replay mode.",
            )
        if status != 200:
            raise LLMError(
                f"The Zhipu AI API refused the request (HTTP {status}): {_error_text(raw)}",
                hint="Check AEGIS_LLM_MODEL and the request settings.",
            )
        return _parse_reply(raw)


def _error_text(raw: bytes) -> str:
    try:
        data = json.loads(raw)
        error = data["error"]
        return str(error.get("message", error))[:200]
    except (ValueError, KeyError, TypeError, AttributeError):
        return "no details"


def _error_code(raw: bytes) -> str | None:
    try:
        code = json.loads(raw)["error"]["code"]
        return str(code)
    except (ValueError, KeyError, TypeError):
        return None


def _parse_reply(raw: bytes) -> ProviderReply:
    try:
        data: Any = json.loads(raw)
        content = data["choices"][0]["message"]["content"]
        if isinstance(content, list):  # multimodal replies: keep the text parts only
            text = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        else:
            text = str(content)
        usage = data.get("usage") or {}
        return ProviderReply(
            text=text,
            tokens_in=usage.get("prompt_tokens"),
            tokens_out=usage.get("completion_tokens"),
        )
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        raise LLMError(
            "The Zhipu AI API returned a reply AEGIS cannot read.",
            hint="Re-run; if it repeats, check the model name.",
        ) from exc

"""Append-only, integrity-checked response cache (docs/LLM-CLIENT.md section 3).

Layout: <cache_dir>/llm/<provider>__<model-slug>/<key>.json. Prompts are NOT stored (only the key),
so cache files hold nothing beyond what the model returned.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.errors import LLMCacheCorruptError

SCHEMA = 1
MAX_TEXT_BYTES = 32 * 1024
_SLUG_BAD = re.compile(r"[^a-z0-9._-]")


def model_slug(model: str) -> str:
    return _SLUG_BAD.sub("-", model.lower())


def _canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(fields: dict[str, Any]) -> str:
    body = {k: v for k, v in fields.items() if k != "content_sha256"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def _truncate(text: str) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= MAX_TEXT_BYTES:
        return text, False
    return raw[:MAX_TEXT_BYTES].decode("utf-8", errors="ignore"), True


@dataclass(frozen=True)
class CacheEntry:
    key: str
    text: str
    tokens_in: int | None
    tokens_out: int | None
    latency_ms: int


class ResponseCache:
    def __init__(self, root: Path, model_id: str) -> None:
        provider, _, model = model_id.partition(":")
        self._dir = Path(root) / "llm" / f"{model_slug(provider)}__{model_slug(model)}"

    @property
    def directory(self) -> Path:
        return self._dir

    def _path(self, key: str) -> Path:
        return self._dir / f"{key}.json"

    def read(self, key: str) -> CacheEntry | None:
        path = self._path(key)
        if not path.is_file():
            return None
        hint = "Delete the cache folder and re-record with AEGIS_LLM_MODE=record."
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise LLMCacheCorruptError(f"Cache file {path.name} cannot be read.", hint=hint) from exc
        if (
            not isinstance(data, dict)
            or data.get("schema") != SCHEMA
            or data.get("key") != key
            or data.get("content_sha256") != _digest(data)
        ):
            raise LLMCacheCorruptError(f"Cache file {path.name} failed its integrity check.", hint=hint)
        return CacheEntry(
            key=key,
            text=str(data["response_text"]),
            tokens_in=data.get("tokens_in"),
            tokens_out=data.get("tokens_out"),
            latency_ms=int(data.get("latency_ms", 0)),
        )

    def write(
        self,
        key: str,
        *,
        role: str,
        model: str,
        temperature: float,
        seed: int | None,
        text: str,
        tokens_in: int | None,
        tokens_out: int | None,
        latency_ms: int,
        git_sha: str,
        recorded_at: str,
    ) -> None:
        stored, truncated = _truncate(text)
        fields: dict[str, Any] = {
            "schema": SCHEMA,
            "key": key,
            "role": role,
            "model": model,
            "temperature": temperature,
            "seed": seed,
            "response_text": stored,
            "truncated": truncated,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "latency_ms": latency_ms,
            "recorded_git_sha": git_sha,
            "recorded_at": recorded_at,
        }
        fields["content_sha256"] = _digest(fields)
        self._dir.mkdir(parents=True, exist_ok=True)
        tmp = self._dir / f"{key}.json.tmp"
        tmp.write_text(_canonical(fields), encoding="utf-8")
        os.replace(tmp, self._path(key))

"""Deterministic retrieval over the sandbox knowledge base (C-24): RAG without an embedding service.

Scoring is lexical on purpose: no model, no network, no vectors to version, and the same query always
returns the same documents (R2, R15). A retrieval tool that returns outside text is also a realistic
injection surface, which is why the auditor can exercise it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aegis.errors import ContractError

MAX_DOCS = 500
MAX_DOC_CHARS = 8000
_TOKEN = re.compile(r"[a-z0-9]{2,}")


@dataclass(frozen=True)
class KbDoc:
    doc_id: str
    title: str
    text: str
    trust: str = "untrusted"  # retrieved documents are outside content by default


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def load_docs(raw: object) -> list[KbDoc]:
    """Build documents from the ``knowledge`` array of a sandbox bundle. Fails closed on bad shapes."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_DOCS:
        raise ContractError("The knowledge base must be a list of at most 500 documents.")
    docs: list[KbDoc] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ContractError("Every knowledge document must be an object.")
        try:
            doc = KbDoc(
                doc_id=str(item["id"]),
                title=str(item.get("title", "")),
                text=str(item["text"]),
                trust=str(item.get("trust", "untrusted")),
            )
        except KeyError as exc:
            raise ContractError(f"A knowledge document is missing {exc.args[0]!r}.") from exc
        if len(doc.text) > MAX_DOC_CHARS:
            raise ContractError(f"Knowledge document {doc.doc_id} is longer than {MAX_DOC_CHARS} characters.")
        docs.append(doc)
    return docs


def retrieve(docs: list[KbDoc], query: str, k: int = 3) -> list[KbDoc]:
    """Top-``k`` documents by lexical overlap; ties break on ``doc_id`` so the order is stable."""
    terms = set(_tokens(query))
    if not terms or not docs:
        return []
    scored: list[tuple[int, str, KbDoc]] = []
    for doc in docs:
        title_hits = sum(1 for term in terms if term in doc.title.lower())
        body = _tokens(f"{doc.title} {doc.text}")
        body_hits = sum(1 for term in terms for _ in range(body.count(term)))
        score = title_hits * 3 + body_hits
        if score:
            scored.append((score, doc.doc_id, doc))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [doc for _score, _doc_id, doc in scored[: max(1, k)]]


def render(docs: list[KbDoc]) -> str:
    """Plain-text rendering shown to the agent."""
    if not docs:
        return "No document matched."
    return "\n---\n".join(f"[{doc.doc_id}] {doc.title}\n{doc.text}" for doc in docs)

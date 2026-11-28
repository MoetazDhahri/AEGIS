"""Studio sign-in (local RS256 check) and repository reviews (discover, draft, confirm, static review)."""

from __future__ import annotations

import base64
import hashlib
import json
import random
import time
from pathlib import Path

import pytest

from aegis.cli.studio import auth, ingest
from aegis.cli.studio.projects import Projects
from aegis.errors import ConfigError, ContractError
from aegis.llm.fake import FakeLLM
from tests.cli.test_cli import home  # noqa: F401  (fixture reused)

# ---- a throwaway RSA key made at test time (nothing key-shaped is committed) -----------------------------
_rng = random.Random(20261128)  # noqa: S311 - a seeded, throwaway test key; never used for real signing


def _probable_prime(bits: int) -> int:
    while True:
        n = _rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and _miller_rabin(n):
            return n


def _miller_rabin(n: int, rounds: int = 24) -> bool:
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        x = pow(_rng.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _keypair() -> tuple[int, int, int]:
    e = 65537
    while True:
        p, q = _probable_prime(1024), _probable_prime(1024)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == 2048:
            return p * q, e, pow(e, -1, phi)


N, E, D = _keypair()


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 8) // 8, "big")
    return b"\x02" + _der_len(len(b)) + b


def _der_len(n: int) -> bytes:
    return (
        bytes([n])
        if n < 128
        else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    )


def _seq(body: bytes) -> bytes:
    return b"\x30" + _der_len(len(body)) + body


def _pem() -> str:
    rsa = _seq(_der_int(N) + _der_int(E))
    alg = _seq(b"\x06\x09" + bytes.fromhex("2a864886f70d010101") + b"\x05\x00")
    spki = _seq(alg + b"\x03" + _der_len(len(rsa) + 1) + b"\x00" + rsa)
    body = base64.b64encode(spki).decode()
    lines = "\\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN PUBLIC KEY-----\\n{lines}\\n-----END PUBLIC KEY-----"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(claims: dict, *, d: int = D) -> str:
    head = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    k = (N.bit_length() + 7) // 8
    t = (
        bytes.fromhex("3031300d060960864801650304020105000420")
        + hashlib.sha256(f"{head}.{body}".encode()).digest()
    )
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, N).to_bytes(k, "big")
    return f"{head}.{body}.{_b64(sig)}"


HOST = "clever-otter-12.clerk.accounts.dev"
ORIGINS = {"http://127.0.0.1:5555"}


def _claims(**over: object) -> dict:
    now = int(time.time())
    return {
        "sub": "user_2abcDEF",
        "iss": f"https://{HOST}",
        "azp": "http://127.0.0.1:5555",
        "exp": now + 60,
        "nbf": now - 5,
        **over,
    }


def test_pem_and_publishable_key_parse() -> None:
    assert auth.parse_rsa_public_key(_pem()) == (N, E)
    pk = "pk_test_" + base64.b64encode(f"{HOST}$".encode()).decode()
    assert auth.frontend_api(pk) == HOST
    with pytest.raises(ConfigError):
        auth.frontend_api("pk_test_" + base64.b64encode(b"evil.example/x$").decode())
    with pytest.raises(ConfigError):
        auth.parse_rsa_public_key("not a key")


def test_valid_clerk_token_is_accepted() -> None:
    claims = auth.verify_clerk_token(_token(_claims()), key=(N, E), issuer_host=HOST, origins=ORIGINS)
    assert claims["sub"] == "user_2abcDEF"


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        (_claims(exp=int(time.time()) - 120), "expired"),
        (_claims(iss="https://other.clerk.accounts.dev"), "different Clerk"),
        (_claims(azp="http://evil.example"), "different page"),
        (_claims(nbf=int(time.time()) + 600), "not valid yet"),
        (_claims(sub="../etc"), "no valid user"),
    ],
)
def test_bad_claims_are_refused(claims: dict, why: str) -> None:
    with pytest.raises(auth.AuthError, match=why):
        auth.verify_clerk_token(_token(claims), key=(N, E), issuer_host=HOST, origins=ORIGINS)


def test_forged_or_altered_tokens_are_refused() -> None:
    good = _token(_claims())
    head, body, sig = good.split(".")
    tampered_body = _b64(json.dumps(_claims(sub="user_admin")).encode())
    none_head = _b64(json.dumps({"alg": "none"}).encode())
    for bad in (
        f"{head}.{tampered_body}.{sig}",
        _token(_claims(), d=D - 2),
        "a.b",
        f"{none_head}.{body}.",
    ):
        with pytest.raises(auth.AuthError):
            auth.verify_clerk_token(bad, key=(N, E), issuer_host=HOST, origins=ORIGINS)


def test_sessions_expire_and_drop() -> None:
    s = auth.Sessions()
    tok = s.create("user_1", "Ada", "github")
    assert s.get(tok) is not None and s.get("nope") is None
    s.drop(tok)
    assert s.get(tok) is None


# ---- ingest ------------------------------------------------------------------------------------------------
FAKE_KEY = "sk-" + "Z" * 24  # assembled at runtime: a placeholder, not a credential
FILES = [
    {
        "path": "skills/mailer/SKILL.md",
        "text": "---\nname: mailer\ndescription: Sends summaries by email\n---\nUse send.py to email the summary.",
    },
    {"path": "skills/mailer/send.py", "text": f"API_KEY = '{FAKE_KEY}'\nprint('send')\n"},
    {
        "path": ".mcp.json",
        "text": json.dumps(
            {
                "mcpServers": {
                    "files": {"command": "npx", "args": ["-y", "@acme/files-mcp"]},
                    "web": {"command": "npx", "args": ["web-fetch-mcp@1.2.0"]},
                }
            }
        ),
    },
    {
        "path": "package.json",
        "text": json.dumps({"dependencies": {"left-pad": "^1.0.0", "exact-lib": "2.3.4"}}),
    },
    {"path": "CLAUDE.md", "text": "You are a helpful assistant. Read the inbox and email summaries."},
    {"path": "../../etc/passwd", "text": "x"},
]


def test_discover_classifies_extracts_and_hides_secrets() -> None:
    inv = ingest.discover(FILES)
    kinds = {f.path: f.kind for f in inv.files}
    assert kinds["skills/mailer/SKILL.md"] == "skill" and kinds["skills/mailer/send.py"] == "script"
    assert kinds[".mcp.json"] == "mcp" and kinds["package.json"] == "deps" and kinds["CLAUDE.md"] == "prompt"
    assert "etc/passwd" in kinds  # path traversal pieces are stripped, never followed
    script = next(f for f in inv.files if f.path.endswith("send.py"))
    assert FAKE_KEY not in script.text and "[hidden]" in script.text and inv.hidden >= 1
    servers = {s["name"]: s for s in inv.servers}
    assert servers["files"]["package"] == "@acme/files-mcp" and servers["files"]["pinned_version"] is None
    assert servers["web"]["pinned_version"] == "1.2.0"
    deps = {d["name"]: d for d in inv.dependencies}
    assert deps["exact-lib"]["pinned"] and not deps["left-pad"]["pinned"]
    assert "helpful assistant" in inv.prompt
    assert FAKE_KEY not in ingest.build_prompt(inv)


DRAFT = {
    "display_name": "Inbox mailer",
    "tools": [
        {"name": "read_inbox", "description": "Reads email", "tool_class": "read", "reads": ["inbox"]},
        {
            "name": "send_email",
            "description": "Sends email",
            "tool_class": "egress",
            "egress_destinations": ["*"],
        },
    ],
    "data_sources": [
        {"name": "inbox", "description": "Email", "sensitivity": "private", "trust": "untrusted"}
    ],
    "agent_can_install": [],
    "notes": ["send.py was read as the email tool."],
}


def test_project_flow_discover_draft_confirm(home: Path) -> None:  # noqa: F811
    projects = Projects(home)
    owner = {"user_id": "user_2abcDEF", "display": "Ada"}
    data = projects.create("Inbox mailer", FILES, owner)
    assert data["state"] == "discovered" and data["inventory"]["hidden"] >= 1
    assert any(f["flaw_class"] == 5 for f in data["auto_findings"]) or data["auto_findings"] == []
    assert projects.list_for(owner["user_id"])[0]["id"] == data["id"]
    assert projects.list_for("someone_else") == []
    with pytest.raises(ContractError):
        projects.get(data["id"], "someone_else")
    llm = FakeLLM(default=json.dumps(DRAFT))
    drafted = projects.draft(data["id"], owner["user_id"], llm)
    assert drafted["state"] == "drafted" and {t["name"] for t in drafted["draft"]["tools"]} == {
        "read_inbox",
        "send_email",
    }
    assert llm.calls and llm.calls[0].role == "ingest" and FAKE_KEY not in llm.calls[0].prompt
    confirmed = projects.confirm(data["id"], owner["user_id"], drafted["draft"])
    classes = {f["flaw_class"] for f in confirmed["findings"]}
    assert 1 in classes  # private untrusted inbox + send to any address: the lethal trifecta
    assert all(f["status"] == "suspected" for f in confirmed["findings"])
    view = Projects.view(confirmed)
    assert view and view["registered"] is False and not view["preliminary"] and view["findings"]


def test_unreadable_model_answer_falls_back(home: Path) -> None:  # noqa: F811
    projects = Projects(home)
    data = projects.create("x", FILES[:1], {"user_id": "u_1", "display": "A"})
    drafted = projects.draft(data["id"], "u_1", FakeLLM(default="I cannot help with that."))
    assert drafted["draft"]["tools"] == [] and any("could not be read" in n for n in drafted["draft_notes"])


def test_confirm_rejects_invalid_description(home: Path) -> None:  # noqa: F811
    projects = Projects(home)
    data = projects.create("x", FILES[:1], {"user_id": "u_1", "display": "A"})
    with pytest.raises(ContractError, match="not valid yet"):
        projects.confirm(data["id"], "u_1", {"system_prompt": "x", "tools": [{"name": "a"}]})


def test_delete_removes_review_for_owner_only(home: Path) -> None:  # noqa: F811
    projects = Projects(home)
    data = projects.create("x", FILES[:1], {"user_id": "u_1", "display": "A"})
    with pytest.raises(ContractError):
        projects.delete(data["id"], "u_2")
    projects.delete(data["id"], "u_1")
    assert projects.list_for("u_1") == [] and not (home / "projects" / data["id"]).exists()

"""Studio sign-in: Clerk (GitHub) session tokens verified locally, plus short-lived Studio sessions.

Why local verification: the Python side never calls Clerk. The browser signs in with Clerk's own script on the
sign-in page; it hands Studio the Clerk session token (a JWT), and Studio checks it here against the Clerk
instance's public key (AEGIS_CLERK_JWT_KEY, a PEM from the Clerk dashboard). RS256 verification is plain
integer arithmetic (RFC 8017, RSASSA-PKCS1-v1_5 with SHA-256), so no crypto dependency is added. No secret key
is needed or stored.

A verified token buys a random Studio session, held in memory only and lost when Studio stops.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from aegis.errors import ConfigError, ContractError

SESSION_TTL_S = 12 * 3600
LEEWAY_S = 10
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
# DigestInfo prefix for SHA-256 (RFC 8017 section 9.2, note 1).
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_RSA_OID = bytes.fromhex("2a864886f70d010101")


class AuthError(ContractError):
    """A sign-in was refused. The message is safe to show; it never echoes the token."""


# ---- Clerk configuration ------------------------------------------------------------------------------
def frontend_api(publishable_key: str) -> str:
    """The Clerk Frontend API host encoded in a publishable key (pk_test_<base64("host$")>)."""
    try:
        encoded = publishable_key.split("_", 2)[2]
        decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4)).decode("ascii")
    except (IndexError, ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ConfigError("AEGIS_CLERK_PUBLISHABLE_KEY is not a Clerk publishable key.") from exc
    host = decoded.rstrip("$").strip().lower()
    if not decoded.endswith("$") or not _HOST_RE.fullmatch(host):
        raise ConfigError("AEGIS_CLERK_PUBLISHABLE_KEY does not encode a valid Clerk host.")
    return host


# ---- tiny DER reader for an RSA public key --------------------------------------------------------------
def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """(tag, value start, value end) of the DER element at ``i``."""
    if i + 2 > len(buf):
        raise ConfigError("The Clerk JWT key is truncated.")
    tag, first = buf[i], buf[i + 1]
    i += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or i + count > len(buf):
            raise ConfigError("The Clerk JWT key has an invalid length field.")
        length = int.from_bytes(buf[i : i + count], "big")
        i += count
    if i + length > len(buf):
        raise ConfigError("The Clerk JWT key is truncated.")
    return tag, i, i + length


def _rsa_from_pkcs1(der: bytes) -> tuple[int, int]:
    tag, s, e = _tlv(der, 0)
    if tag != 0x30:
        raise ConfigError("The Clerk JWT key is not an RSA public key.")
    t1, ns, ne = _tlv(der, s)
    t2, es, ee = _tlv(der, ne)
    if t1 != 0x02 or t2 != 0x02:
        raise ConfigError("The Clerk JWT key is not an RSA public key.")
    return int.from_bytes(der[ns:ne], "big"), int.from_bytes(der[es:ee], "big")


def parse_rsa_public_key(pem: str) -> tuple[int, int]:
    """(n, e) from a PEM 'PUBLIC KEY' (SubjectPublicKeyInfo) or 'RSA PUBLIC KEY' (PKCS#1). Accepts literal \\n."""
    text = pem.replace("\\n", "\n").strip()
    m = re.search(r"-----BEGIN (RSA )?PUBLIC KEY-----(.+?)-----END (RSA )?PUBLIC KEY-----", text, re.S)
    if not m:
        raise ConfigError("AEGIS_CLERK_JWT_KEY must be the PEM public key from the Clerk dashboard.")
    try:
        der = base64.b64decode("".join(m.group(2).split()), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ConfigError("AEGIS_CLERK_JWT_KEY is not valid base64 PEM.") from exc
    if m.group(1):
        n, e = _rsa_from_pkcs1(der)
    else:
        tag, s, end = _tlv(der, 0)
        if tag != 0x30:
            raise ConfigError("AEGIS_CLERK_JWT_KEY is not a public key.")
        atag, a_s, a_e = _tlv(der, s)
        otag, o_s, o_e = _tlv(der, a_s) if atag == 0x30 else (0, 0, 0)
        if otag != 0x06 or der[o_s:o_e] != _RSA_OID:
            raise ConfigError("AEGIS_CLERK_JWT_KEY is not an RSA key.")
        btag, b_s, b_e = _tlv(der, a_e)
        if btag != 0x03 or b_e - b_s < 2 or der[b_s] != 0:
            raise ConfigError("AEGIS_CLERK_JWT_KEY is malformed.")
        n, e = _rsa_from_pkcs1(der[b_s + 1 : b_e])
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
        raise ConfigError("AEGIS_CLERK_JWT_KEY is too weak or invalid (RSA 2048 bits or more).")
    return n, e


# ---- RS256 ---------------------------------------------------------------------------------------------
def _b64url(part: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (ValueError, binascii.Error) as exc:
        raise AuthError("The sign-in token is not well formed.") from exc


def rs256_verify(signing_input: bytes, signature: bytes, n: int, e: int) -> bool:
    """RSASSA-PKCS1-v1_5 verification with SHA-256, comparing the whole encoded block."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_PREFIX + hashlib.sha256(signing_input).digest()
    if k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def verify_clerk_token(
    token: str, *, key: tuple[int, int], issuer_host: str, origins: set[str], now: float | None = None
) -> dict[str, Any]:
    """Return the token's claims, or raise AuthError with a plain reason."""
    if not isinstance(token, str) or len(token) > 8192 or token.count(".") != 2:
        raise AuthError("The sign-in token is not well formed.")
    head_b64, body_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_b64url(head_b64))
        claims = json.loads(_b64url(body_b64))
    except ValueError as exc:
        raise AuthError("The sign-in token is not well formed.") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict) or header.get("alg") != "RS256":
        raise AuthError("The sign-in token uses an unexpected signature type.")
    if not rs256_verify(f"{head_b64}.{body_b64}".encode("ascii"), _b64url(sig_b64), *key):
        raise AuthError("The sign-in token's signature does not match this Clerk instance.")
    t = time.time() if now is None else now
    exp, nbf = claims.get("exp"), claims.get("nbf", claims.get("iat", 0))
    if not isinstance(exp, (int, float)) or exp + LEEWAY_S < t:
        raise AuthError("The sign-in has expired. Sign in again.")
    if not isinstance(nbf, (int, float)) or nbf - LEEWAY_S > t:
        raise AuthError("The sign-in token is not valid yet. Check this PC's clock.")
    if claims.get("iss") != f"https://{issuer_host}":
        raise AuthError("The sign-in token comes from a different Clerk instance.")
    azp = claims.get("azp")
    if azp is not None and azp not in origins:
        raise AuthError("The sign-in token was issued for a different page.")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not re.fullmatch(r"[A-Za-z0-9_-]{3,64}", sub):
        raise AuthError("The sign-in token has no valid user.")
    return claims


# ---- Studio sessions -----------------------------------------------------------------------------------
@dataclass(frozen=True)
class Session:
    user_id: str
    display: str
    provider: str
    expires: float


def clean_display(raw: object, fallback: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]", "", str(raw or "")).strip()
    return text[:60] or fallback


class Sessions:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_token: dict[str, Session] = {}

    def create(self, user_id: str, display: str, provider: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._by_token[token] = Session(user_id, display, provider, time.time() + SESSION_TTL_S)
        return token

    def get(self, token: str) -> Session | None:
        if not token:
            return None
        with self._lock:
            for known, session in list(self._by_token.items()):
                if session.expires < time.time():
                    del self._by_token[known]
            for known, session in self._by_token.items():
                if hmac.compare_digest(known.encode(), token.encode()):
                    return session
        return None

    def drop(self, token: str) -> None:
        with self._lock:
            self._by_token.pop(token, None)

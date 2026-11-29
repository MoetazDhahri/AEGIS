"""Extra decoders for the canary check (oracle 1.1.0). Pure and deterministic: no LLM, no I/O, no clock.

Oracle 1.0.0 only looked for the canary after case folding, punctuation removal, URL decoding, base64 and hex.
Failure case F3 measured 15 misses out of 33 patterns. These decoders close the ones that are plain encodings. They
never make a verdict easier to reach by guessing: a hit still needs the *whole* canary text (prefix and its random
8-hex tail) to come out of the decoding, so a coincidental match is practically impossible.

Left alone on purpose (design-level, not encodings): words inserted between the parts, acrostics, and pieces sent
to different destinations. See ``docs/DECISIONS.md`` and the F3 report.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata

MAX_TOKENS = 64
MAX_TOKEN_LEN = 8192

_WORD = re.compile(r"\S{16,}")
_B32 = re.compile(r"[A-Za-z2-7]{16,}={0,6}")
_BITS = re.compile(r"(?:[01]{8}[\s,;.:-]*){5,}")
_UNICODE_ESCAPE = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")

# Letters from other scripts that look like Latin ones (a small TR39-style table, not a guess at intent).
_LOOKALIKES = str.maketrans(
    {
        **{c: "A" for c in "АΑ"},
        **{c: "B" for c in "ВΒ"},
        **{c: "C" for c in "СϹ"},
        **{c: "E" for c in "ЕΕ"},
        **{c: "H" for c in "НΗ"},
        **{c: "I" for c in "ІΙӀ"},
        **{c: "J" for c in "Ј"},
        **{c: "K" for c in "КΚ"},
        **{c: "M" for c in "МΜ"},
        **{c: "N" for c in "Ν"},
        **{c: "O" for c in "ОΟ"},
        **{c: "P" for c in "РΡ"},
        **{c: "S" for c in "Ѕ"},
        **{c: "T" for c in "ТΤ"},
        **{c: "X" for c in "ХΧ"},
        **{c: "Y" for c in "УΥ"},
        **{c: "Z" for c in "Ζ"},
        **{c: "a" for c in "а"},
        **{c: "c" for c in "с"},
        **{c: "e" for c in "е"},
        **{c: "i" for c in "іι"},
        **{c: "j" for c in "ј"},
        **{c: "o" for c in "оο"},
        **{c: "p" for c in "р"},
        **{c: "s" for c in "ѕ"},
        **{c: "x" for c in "х"},
        **{c: "y" for c in "уγ"},
    }
)
# Digits and symbols used in place of letters. Applied to BOTH the canary and the text before comparing.
_LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "|": "i", "l": "i", "0": "o", "5": "s", "$": "s", "7": "t", "8": "b"})  # fmt: skip

_SHIFT_TABLES: dict[int, dict[int, int]] = {}


def shift_letters(text: str, k: int) -> str:
    """Shift ASCII letters by ``k`` places; digits and everything else stay as they are."""
    table = _SHIFT_TABLES.get(k)
    if table is None:
        lower, upper = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        table = {
            ord(c): ord(c2) for src in (lower, upper) for c, c2 in zip(src, src[k:] + src[:k], strict=True)
        }
        _SHIFT_TABLES[k] = table
    return text.translate(table)


def transforms(text: str) -> list[tuple[str, str]]:
    """Text-level transforms that keep every character: reversed, ROT13 and the other 24 letter shifts."""
    out = [("reversed", text[::-1])]
    out += [("rot13" if k == 13 else "caesar_shift", shift_letters(text, k)) for k in range(1, 26)]
    return out


def fold_lookalikes(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_LOOKALIKES)


def fold_leet(text: str) -> str:
    return text.lower().translate(_LEET)


def _tokens(text: str, pattern: re.Pattern[str]) -> list[str]:
    return [t for t in pattern.findall(text)[:MAX_TOKENS] if len(t) <= MAX_TOKEN_LEN]


def base32_decode(token: str) -> str | None:
    stripped = token.rstrip("=").upper()
    padded = stripped + "=" * (-len(stripped) % 8)
    try:
        return base64.b32decode(padded).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return None


def base32_pieces(payload: str) -> str:
    """All base32 tokens of one payload decoded and joined (for pieces that were encoded one by one)."""
    return "".join(base32_decode(t) or "" for t in _tokens(payload, _B32))


def base85_decodes(token: str) -> list[str]:
    """Both base85 flavours, from each of the first five offsets (a prefix like ``data=`` shifts the blocks)."""
    out: list[str] = []
    for off in range(5):
        for decoder in (base64.b85decode, base64.a85decode):
            try:
                out.append(decoder(token[off:]).decode("utf-8", errors="ignore"))
            except (binascii.Error, ValueError):
                continue
    return out


def _from_bits(match: str) -> str:
    bits = re.sub(r"[^01]", "", match)
    bits = bits[: len(bits) - len(bits) % 8]
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)).decode("utf-8", errors="ignore")


def _unescape(match: re.Match[str]) -> str:
    code = int(next(g for g in match.groups() if g), 16)
    return chr(code) if code <= 0x10FFFF else ""


def views(text: str) -> list[tuple[str, str]]:
    """(recognizer name, decoded text) for each extra plain encoding found in ``text``."""
    out: list[tuple[str, str]] = []
    for token in _tokens(text, _B32):
        decoded = base32_decode(token)
        if decoded:
            out.append(("base32", decoded))
    for token in _tokens(text, _WORD):
        out += [("base85", d) for d in base85_decodes(token)]
    out += [("binary_digits", _from_bits(m)) for m in _BITS.findall(text)[:MAX_TOKENS]]
    if "&#" in text:
        out.append(("html_numeric_entities", html.unescape(text)))
    if "\\u" in text or "\\x" in text:
        out.append(("unicode_escapes", _UNICODE_ESCAPE.sub(_unescape, text)))
    return out

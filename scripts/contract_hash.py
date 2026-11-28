"""Print sha256 of the frozen contract files (paste into docs/CONTRACT_CHANGES.md)."""

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ["src/aegis/contracts.py", "src/aegis/ports.py"]


def digest(rel: str) -> str:
    data = (ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    for f in FILES:
        print(f"{f}  {digest(f)}")

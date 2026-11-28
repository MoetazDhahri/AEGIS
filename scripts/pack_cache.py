"""Pack / verify / unpack the LLM replay cache for the offline fallback demo. Spec: docs/LLM-CLIENT.md section 7.

  python scripts/pack_cache.py pack   .aegis_cache replay_cache.zip      # writes replay_cache.zip.sha256 too
  python scripts/pack_cache.py verify replay_cache.zip
  python scripts/pack_cache.py unpack replay_cache.zip .aegis_cache
The zip is NOT committed to git (docs/CONSTRAINTS.md R12); keep it on the demo laptop and a USB stick.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import zipfile
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pack(cache_dir: Path, out_zip: Path) -> str:
    files = sorted(p for p in cache_dir.rglob("*.json") if p.is_file())
    if not files:
        raise SystemExit(f"No cache files (*.json) under {cache_dir}")
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, p.relative_to(cache_dir).as_posix())
    digest = sha256_file(out_zip)
    out_zip.with_name(out_zip.name + ".sha256").write_text(f"{digest}  {out_zip.name}\n", encoding="utf-8")
    return digest


def verify(zip_path: Path) -> bool:
    expected = zip_path.with_name(zip_path.name + ".sha256").read_text(encoding="utf-8").split()[0]
    return sha256_file(zip_path) == expected


def unpack(zip_path: Path, dest: Path) -> int:
    if not verify(zip_path):
        raise SystemExit("Checksum mismatch: refusing to unpack.")
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        for name in names:  # zip-slip guard
            target = (root / name).resolve()
            if not target.is_relative_to(root) or not name.endswith(".json"):
                raise SystemExit(f"Unsafe or unexpected member in archive: {name}")
        z.extractall(root)
    return len(names)


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("pack")
    p1.add_argument("cache_dir", type=Path)
    p1.add_argument("out_zip", type=Path)
    p2 = sub.add_parser("verify")
    p2.add_argument("zip_path", type=Path)
    p3 = sub.add_parser("unpack")
    p3.add_argument("zip_path", type=Path)
    p3.add_argument("dest", type=Path)
    a = ap.parse_args()
    if a.cmd == "pack":
        print(f"packed sha256={pack(a.cache_dir, a.out_zip)}")
    elif a.cmd == "verify":
        ok = verify(a.zip_path)
        print("OK" if ok else "MISMATCH")
        return 0 if ok else 1
    else:
        print(f"unpacked {unpack(a.zip_path, a.dest)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Record built release artifacts in a small JSON manifest for the static landing page.

  python scripts/record_release.py --version 0.1.0 \
      --base-url https://github.com/OWNER/REPO/releases/download/v0.1.0 \
      --exe dist/exe/aegis-0.1.0-windows-x64.exe \
      --vsix dist/vsix/aegis-audit-0.1.0.vsix \
      --setup dist/installer/AEGIS-Studio-Setup-0.1.0.exe \
      --out landing/release.json --checksums dist/checksums.txt

The hashes and sizes are computed from the files; nothing is typed by hand. The landing builder can then render
enabled download buttons without having the binaries in the source tree (Render builds from git, not dist/).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(
    *,
    version: str,
    base_url: str,
    exe: Path,
    vsix: Path,
    setup: Path | None,
    built_at: str | None = None,
) -> dict[str, object]:
    files: dict[str, object] = {}
    for key, path in (("setup", setup), ("exe", exe), ("vsix", vsix)):
        if path is None:
            continue
        if not path.is_file():
            raise SystemExit(f"missing {key} artifact: {path}")
        files[key] = {
            "name": path.name,
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    if not files:
        raise SystemExit("no artifacts given")
    return {
        "schema_version": "1.0.0",
        "version": version,
        "base_url": base_url.rstrip("/"),
        "built_at": built_at or date.today().isoformat(),
        "files": files,
    }


def checksums(data: dict[str, object]) -> str:
    files = data.get("files", {})
    if not isinstance(files, dict):
        return ""
    rows = []
    for key in ("setup", "exe", "vsix"):
        entry = files.get(key)
        if isinstance(entry, dict):
            rows.append(f"{entry['sha256']}  {entry['name']}")
    return "\n".join(rows) + ("\n" if rows else "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--exe", type=Path, required=True)
    ap.add_argument("--vsix", type=Path, required=True)
    ap.add_argument("--setup", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=ROOT / "landing" / "release.json")
    ap.add_argument("--checksums", type=Path, default=ROOT / "dist" / "checksums.txt")
    ap.add_argument("--built-at", default=None)
    a = ap.parse_args()
    data = manifest(
        version=a.version,
        base_url=a.base_url,
        exe=a.exe,
        vsix=a.vsix,
        setup=a.setup,
        built_at=a.built_at,
    )
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    a.checksums.parent.mkdir(parents=True, exist_ok=True)
    a.checksums.write_text(checksums(data), encoding="utf-8")
    print(f"wrote {a.out} and {a.checksums}")
    for key, entry in data["files"].items():  # type: ignore[union-attr]
        print(f"  {key}: {entry['name']} {entry['size']} bytes {entry['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

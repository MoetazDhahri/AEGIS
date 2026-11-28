"""Build the static landing page with real download links, sizes and SHA-256 checksums. Spec: docs/DISTRIBUTION.md.

  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --out dist/landing
  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --out dist/landing --base-url https://example.org/aegis/
  python scripts/build_landing.py --exe-dir dist/exe --vsix-dir dist/vsix --setup-dir dist/installer --out site --allow-missing

Never invents a hash or a file: a missing artifact is an error unless --allow-missing, in which case that button is
rendered disabled ("Not built yet"). The page has no JavaScript, no analytics, no external resources (R11).
"""

from __future__ import annotations

import argparse
import hashlib
import html
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "landing" / "index.template.html"
STATIC = ["style.css", "favicon.svg"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def human_size(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


def find_one(directory: Path, pattern: str, label: str, allow_missing: bool) -> Path | None:
    matches = sorted(directory.glob(pattern)) if directory.is_dir() else []
    if len(matches) == 1:
        return matches[0]
    if allow_missing and not matches:
        return None
    raise SystemExit(f"Expected exactly one {label} matching {pattern} in {directory}, found {len(matches)}.")


def button(label: str, href: str | None, note: str) -> str:
    if href is None:
        return (
            f'<span class="btn btn-disabled" aria-disabled="true">{html.escape(label)} (not built yet)</span>'
        )
    return f'<a class="btn" href="{html.escape(href, quote=True)}" download>{html.escape(label)}</a><p class="note">{note}</p>'


def build(
    exe_dir: Path,
    vsix_dir: Path,
    out: Path,
    base_url: str,
    allow_missing: bool,
    setup_dir: Path | None = None,
) -> dict[str, str]:
    template = TEMPLATE.read_text(encoding="utf-8")
    exe = find_one(exe_dir, "aegis-*-windows-x64.exe", "Windows executable", allow_missing)
    vsix = find_one(vsix_dir, "*.vsix", "VS Code extension", allow_missing)
    # The Studio installer is optional: without --setup-dir its button is shown disabled, never invented.
    setup = (
        find_one(setup_dir, "AEGIS-Studio-Setup-*.exe", "Studio installer", allow_missing)
        if setup_dir is not None
        else None
    )
    if out.exists():
        shutil.rmtree(out)
    (out / "downloads").mkdir(parents=True)
    for name in STATIC:
        shutil.copy2(ROOT / "landing" / name, out / name)

    version = "unreleased"
    sums: list[str] = []
    values: dict[str, str] = {}
    for key, art, label in (
        ("SETUP", setup, "Download AEGIS Studio for Windows"),
        ("EXE", exe, "Download for Windows (.exe)"),
        ("VSIX", vsix, "Download VS Code extension (.vsix)"),
    ):
        if art is None:
            values[f"{key}_BUTTON"] = button(label, None, "")
            values[f"{key}_SHA256"] = "not built"
            values[f"{key}_FILE"] = "not built"
            values[f"{key}_SIZE"] = "-"
            continue
        shutil.copy2(art, out / "downloads" / art.name)
        digest, size = sha256_file(art), art.stat().st_size
        sums.append(f"{digest}  {art.name}")
        href = f"{base_url.rstrip('/')}/downloads/{art.name}" if base_url else f"downloads/{art.name}"
        values[f"{key}_BUTTON"] = button(label, href, f"{html.escape(art.name)} - {human_size(size)}")
        values[f"{key}_SHA256"] = digest
        values[f"{key}_FILE"] = art.name
        values[f"{key}_SIZE"] = human_size(size)
        m = re.search(r"-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)(?:-windows-x64\.exe|\.vsix|\.exe)$", art.name)
        if m and (key in ("SETUP", "EXE") or version == "unreleased"):
            version = m.group(1)
    (out / "downloads" / "checksums.txt").write_text(
        "\n".join(sums) + ("\n" if sums else ""), encoding="utf-8"
    )
    values["VERSION"] = html.escape(version)
    page = template
    for k, v in values.items():
        page = page.replace("{{" + k + "}}", v if k.endswith("_BUTTON") else html.escape(v))
    leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", page)
    if leftover:
        raise SystemExit(f"Unreplaced placeholders in template: {sorted(set(leftover))}")
    (out / "index.html").write_text(page, encoding="utf-8")
    return values


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe-dir", type=Path, required=True)
    ap.add_argument("--vsix-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument(
        "--base-url", default="", help="absolute URL prefix for download links (default: relative)"
    )
    ap.add_argument(
        "--setup-dir", type=Path, default=None, help="folder with AEGIS-Studio-Setup-<version>.exe (optional)"
    )
    ap.add_argument("--allow-missing", action="store_true")
    a = ap.parse_args()
    values = build(a.exe_dir, a.vsix_dir, a.out, a.base_url, a.allow_missing, a.setup_dir)
    print(f"landing page written to {a.out} (version {values['VERSION']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

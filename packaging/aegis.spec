# PyInstaller spec for the single-file Windows console executable. Built by packaging/build_exe.ps1.
# Data files must be listed here: the exe has no source tree. Add report templates when C-08 lands.
from pathlib import Path

ROOT = Path(SPECPATH).parent  # noqa: F821 - SPECPATH is injected by PyInstaller

datas = [(str(ROOT / "src" / "aegis" / "store" / "schema.sql"), "aegis/store")]
templates = ROOT / "src" / "aegis" / "report" / "templates"
if templates.is_dir() and any(templates.iterdir()):
    datas.append((str(templates), "aegis/report/templates"))
EXCLUDE_PARTS = {"ground_truth"}  # labels never ship (docs/THREAT-MODEL.md T30)
EXCLUDE_NAMES = {"SPLIT.lock", ".gitkeep"}
for folder in ("eval_data", "data"):  # synthetic demo data ships inside the exe so a fresh machine can demo
    base = ROOT / folder
    if base.is_dir():
        for f in sorted(base.rglob("*")):
            rel = f.relative_to(ROOT)
            if f.is_file() and not (EXCLUDE_PARTS & set(rel.parts)) and f.name not in EXCLUDE_NAMES:
                datas.append((str(f), str(rel.parent)))

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "entry.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=[],
    excludes=["tkinter", "unittest", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="aegis",
    console=True,
    debug=False,
    strip=False,
    upx=False,  # UPX-packed binaries trigger antivirus false positives
    runtime_tmpdir=None,
    version=str(ROOT / "packaging" / "version_info.txt"),
)

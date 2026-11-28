# PyInstaller spec for the AEGIS Studio desktop app: a windowed, one-folder build (fast start, no console).
# Built by packaging/build_desktop.ps1 and wrapped by packaging/installer.iss. Not run unless asked (D-015).
from pathlib import Path

ROOT = Path(SPECPATH).parent  # noqa: F821 - SPECPATH is injected by PyInstaller
SRC = ROOT / "src" / "aegis"

datas = [
    (str(SRC / "store" / "schema.sql"), "aegis/store"),
    (str(SRC / "report" / "templates"), "aegis/report/templates"),
    (str(SRC / "cli" / "studio" / "static"), "aegis/cli/studio/static"),
]
# Workspace sign-in configuration (public keys only; the launcher reads nothing else from it). Optional.
defaults = ROOT / "packaging" / "aegis.defaults.env"
if defaults.is_file():
    datas.append((str(defaults), "."))
EXCLUDE_PARTS = {"ground_truth"}  # labels never ship (docs/THREAT-MODEL.md T30)
EXCLUDE_NAMES = {"SPLIT.lock", ".gitkeep"}
for folder in ("eval_data", "data"):  # sample agents ship with the app
    base = ROOT / folder
    if base.is_dir():
        for f in sorted(base.rglob("*")):
            rel = f.relative_to(ROOT)
            if f.is_file() and not (EXCLUDE_PARTS & set(rel.parts)) and f.name not in EXCLUDE_NAMES:
                datas.append((str(f), str(rel.parent)))

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "studio_launcher.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=["aegis.cli.main", "aegis.llm"],
    excludes=["tkinter", "unittest", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure)  # noqa: F821
exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AEGIS Studio",
    console=False,
    debug=False,
    strip=False,
    upx=False,  # UPX-packed binaries trigger antivirus false positives
    icon=str(ROOT / "packaging" / "aegis.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
)
coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="AEGIS Studio",
)

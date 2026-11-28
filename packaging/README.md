# Packaging

Two deliverables, both built on Windows from this folder. Nothing here runs unless someone asks for a build.

| Deliverable | Spec | Output |
|---|---|---|
| AEGIS Studio desktop installer | `studio.spec` + `installer.iss`, driven by `build_desktop.ps1` | `dist/installer/AEGIS-Studio-Setup-<version>.exe` and `.sha256` |
| `aegis` command line | `aegis.spec`, driven by `build_exe.ps1` | `dist/exe/aegis-<version>-windows-x64.exe` and `.sha256` |

## Desktop app

- `studio_launcher.py` is the entry point of `AEGIS Studio.exe`. It runs Studio on 127.0.0.1 inside the app process and opens it in its own window (Edge or Chrome app mode, with a separate profile). Closing the window stops Studio. A second launch reuses the running instance.
- Per-user data: `%LOCALAPPDATA%\AEGIS` holds `workspace\` (reviews and the findings database), `logs\studio.log`, `window\` (the app window's profile) and `aegis.env` (the user's settings, such as the model provider and key). The install folder is never written to, and uninstalling keeps user data.
- Sign-in for a workspace: put `AEGIS_CLERK_PUBLISHABLE_KEY` and `AEGIS_CLERK_JWT_KEY` in `packaging/aegis.defaults.env` before building. The launcher reads only the sign-in keys from that file, and the build refuses to run if it contains `AEGIS_LLM_*`. The file is gitignored.
- The installer is per-user (no administrator rights). It adds a Start menu entry, an optional desktop shortcut, and the command line in `cli\aegis.exe`.

## Build

```powershell
pip install ".[build]"          # PyInstaller
.\packaging\build_desktop.ps1   # also builds the command line; needs Inno Setup 6
```

`make_icon.py` redraws `aegis.ico` from the AEGIS mark using the standard library only.

Builds are unsigned until a code-signing certificate is available, so Windows SmartScreen warns on first run.

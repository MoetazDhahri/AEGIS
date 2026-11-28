"""AEGIS Studio desktop launcher (the "AEGIS Studio" shortcut). Entry point of the windowed desktop build.

What a double-click does:
1. Uses the per-user data folder (Windows: %LOCALAPPDATA%\\AEGIS; macOS: ~/Library/Application Support/AEGIS;
   Linux: ~/.local/share/aegis). The install folder is never written to.
2. If Studio is already running for this user, opens another window on it and exits.
3. Otherwise starts the Studio server in this process (127.0.0.1 only), then opens it in a dedicated app window
   (Microsoft Edge or Google Chrome in app mode, with its own profile so the window is its own process).
4. When that window closes, the server stops.

This file lives outside src/ on purpose: starting the window needs a child process, which the product code may
not do (tests/test_architecture.py, R6). The launcher only starts a local browser on a loopback address.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import subprocess  # noqa: S404 - launching the local app window is this file's job
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any

APP = "AEGIS"
STATE_FILE = "studio.json"


def data_dir() -> Path:
    system = platform.system()
    if system == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / APP
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / APP
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / APP.lower()


def find_browser() -> str | None:
    """A Chromium-based browser that supports --app windows, preferring Edge (always present on Windows 10/11)."""
    candidates: list[Path] = []
    system = platform.system()
    if system == "Windows":
        for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
            root = os.environ.get(env)
            if root:
                candidates += [
                    Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe",
                    Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe",
                ]
    elif system == "Darwin":
        candidates += [
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        ]
    else:
        for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
            for d in os.environ.get("PATH", "").split(os.pathsep):
                candidates.append(Path(d) / name)
    return next((str(c) for c in candidates if c.is_file()), None)


def _probe(state: dict[str, Any]) -> bool:
    """True when the Studio described by ``state`` answers with its key (so it is ours and alive)."""
    try:
        port = int(state["port"])
        req = urllib.request.Request(  # noqa: S310 - fixed loopback URL built from our own state file
            f"http://127.0.0.1:{port}/api/auth/config", headers={"X-Aegis-Token": str(state["token"])}
        )
        with urllib.request.urlopen(req, timeout=2) as res:  # noqa: S310
            return bool(res.status == 200)
    except (OSError, ValueError, KeyError):
        return False


def open_window(url: str, profile: Path) -> subprocess.Popen[bytes] | None:
    browser = find_browser()
    if browser is None:
        webbrowser.open(url)
        return None
    args = [
        browser,
        f"--app={url}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate",
        "--window-size=1440,900",
    ]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(args, creationflags=flags)  # noqa: S603 - fixed argument list, no shell


# The build may carry the workspace's sign-in configuration. Only these keys are read from it: they are public
# (a Clerk publishable key and a JWT *public* key). Model keys never come from the bundle.
BUNDLED_KEYS = {"AEGIS_STUDIO_AUTH", "AEGIS_CLERK_PUBLISHABLE_KEY", "AEGIS_CLERK_JWT_KEY"}
BUNDLED_FILE = "aegis.defaults.env"


def _bundled_defaults() -> dict[str, str]:
    from aegis.config import parse_dotenv

    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    path = base / BUNDLED_FILE
    if not path.is_file():
        return {}
    return {
        k: v for k, v in parse_dotenv(path.read_text(encoding="utf-8")).items() if k in BUNDLED_KEYS and v
    }


def _load_settings(home: Path, user_env: Path) -> Any:
    """Bundled sign-in defaults, then the user's aegis.env, then real AEGIS_* environment variables."""
    from aegis.config import load_settings, parse_dotenv
    from aegis.errors import ConfigError

    merged = _bundled_defaults()
    if user_env.is_file():
        merged.update({k: v for k, v in parse_dotenv(user_env.read_text(encoding="utf-8")).items() if v})
    merged.update({k: v for k, v in os.environ.items() if k.startswith("AEGIS_") and v})
    try:
        return load_settings(env=merged, dotenv_path=None, overrides={"home": home})
    except ConfigError as exc:
        if not exc.message.startswith("AEGIS_LLM_MODE="):
            raise
        logging.getLogger("aegis.launcher").warning("AI features are off: %s", exc.message)
        return load_settings(env=merged, dotenv_path=None, overrides={"home": home, "llm_mode": "fake"})


def main() -> int:
    root = data_dir()
    (root / "logs").mkdir(parents=True, exist_ok=True)
    log_file = root / "logs" / "studio.log"
    if sys.stdout is None or getattr(sys, "frozen", False):  # windowed build: there is no console
        stream = open(log_file, "a", encoding="utf-8", buffering=1)  # noqa: SIM115 - lives for the process
        sys.stdout = sys.stderr = stream
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    state_path = root / STATE_FILE

    if state_path.is_file():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
        if _probe(state):
            open_window(f"http://127.0.0.1:{state['port']}/#t={state['token']}", root / "window")
            return 0
        state_path.unlink(missing_ok=True)

    from aegis.cli.studio.server import Studio, make_server, serve_in_thread
    from aegis.logsetup import configure_logging

    settings = _load_settings(root / "workspace", root / "aegis.env")
    configure_logging(level=settings.log_level, log_file=log_file)
    studio = Studio(settings)
    server = make_server(studio, 0)
    serve_in_thread(server)
    state_path.write_text(
        json.dumps({"port": studio.port, "token": studio.token, "pid": os.getpid()}), encoding="utf-8"
    )
    logging.getLogger("aegis.launcher").info("Studio started on 127.0.0.1:%s", studio.port)
    try:
        window = open_window(studio.url(), root / "window")
        if window is not None:
            window.wait()
        else:  # no app-mode browser: keep serving the default browser until the process is ended
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        state_path.unlink(missing_ok=True)
        logging.getLogger("aegis.launcher").info("Studio stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())

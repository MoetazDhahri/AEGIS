"""Desktop launcher (packaging/studio_launcher.py): data folder, bundled sign-in defaults, settings precedence."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def launcher(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "studio_launcher", ROOT / "packaging" / "studio_launcher.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for var in [k for k in __import__("os").environ if k.startswith("AEGIS_")]:
        monkeypatch.delenv(var, raising=False)
    return mod


def test_data_folder_is_per_user_and_never_the_install_folder(
    launcher: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(launcher.platform, "system", lambda: "Windows")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert launcher.data_dir() == tmp_path / "AEGIS"
    monkeypatch.setattr(launcher.platform, "system", lambda: "Darwin")
    assert launcher.data_dir().parts[-3:] == ("Library", "Application Support", "AEGIS")


def test_bundled_file_only_supplies_sign_in_keys(
    launcher: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "aegis.defaults.env").write_text(
        "AEGIS_STUDIO_AUTH=off\nAEGIS_LLM_API_KEY=should-never-be-read\nAEGIS_HOME=C:/elsewhere\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert launcher._bundled_defaults() == {"AEGIS_STUDIO_AUTH": "off"}


def test_user_file_overrides_bundle_and_missing_model_key_degrades(
    launcher: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "aegis.defaults.env").write_text("AEGIS_STUDIO_AUTH=clerk\n", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    user = tmp_path / "aegis.env"
    user.write_text("AEGIS_STUDIO_AUTH=off\nAEGIS_LLM_MODE=record\n", encoding="utf-8")
    settings = launcher._load_settings(tmp_path / "workspace", user)
    assert settings.studio_auth == "off"
    assert settings.llm_mode == "fake"  # record without a key: Studio still opens, AI features off
    assert settings.home == tmp_path / "workspace"

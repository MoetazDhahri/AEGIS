"""Reviews of the user's own repositories ("projects"): stored per signed-in person under .aegis/projects/.

What a project review is, and is not:
- It is a static review. The analyzer (role A) runs on the description; every finding stays "suspected".
- It never registers the project as a target and never attacks it: dynamic proof runs only against the
  synthetic agents registered as ours (R4). The UI says so.
- Only redacted file text is stored (secrets replaced with [hidden]); nothing leaves .aegis except the draft
  request to the model provider the user configured, which the UI announces before it is sent.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from aegis.agents.dataset import find_data_root
from aegis.agents.registry_mock import MockRegistry
from aegis.analyzer.analyze import analyze
from aegis.analyzer.loader import parse_manifest
from aegis.cli.studio import ingest
from aegis.cli.studio.views import line_index
from aegis.contracts import AgentManifest, Finding
from aegis.errors import ContractError
from aegis.ports import LLMClient

_PID_RE = re.compile(r"^p[0-9]{14}[a-z0-9]{4}$")


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    s = s if s and s[0].isalpha() else f"repo_{s}"
    return s[:40] or "repo"


def validate_manifest(data: dict[str, Any]) -> AgentManifest:
    """Validate through role A's loader so the same size limits and checks apply as for shipped manifests."""
    try:
        text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        return parse_manifest(text, source_name="description")
    except Exception as exc:  # noqa: BLE001 - turned into a plain message for the person editing the draft
        raise ContractError(
            f"The description is not valid yet: {exc}", hint="Fix the field named above and confirm again."
        ) from exc


def _registry() -> MockRegistry:
    return MockRegistry.from_file(find_data_root() / "data" / "mock_registry.json")


def review(manifest: AgentManifest) -> list[Finding]:
    """Static review only. Stretch classes on: real repos are where MCP pins and auto-run flags matter."""
    return analyze(manifest, _registry(), stretch=True)


class Projects:
    def __init__(self, home: Path) -> None:
        self.root = home / "projects"
        self._lock = threading.Lock()

    # ---- storage ----------------------------------------------------------------------------------
    def _dir(self, pid: str) -> Path:
        if not _PID_RE.fullmatch(pid):
            raise ContractError("That is not a project id.")
        return self.root / pid

    def _load(self, pid: str, owner: str) -> dict[str, Any]:
        path = self._dir(pid) / "project.json"
        if not path.is_file():
            raise ContractError("No such project.")
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        if data.get("owner", {}).get("user_id") != owner:
            raise ContractError("No such project.")  # same message: do not reveal other people's projects
        return data

    def _save(self, data: dict[str, Any]) -> None:
        d = self._dir(data["id"])
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / "project.json.tmp"
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        tmp.replace(d / "project.json")

    def list_for(self, owner: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.root.is_dir():
            return out
        for p in sorted(self.root.glob("p*/project.json"), reverse=True):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            if data.get("owner", {}).get("user_id") == owner:
                out.append(self.summary(data))
        return out

    @staticmethod
    def summary(data: dict[str, Any]) -> dict[str, Any]:
        findings = data.get("findings") or data.get("auto_findings") or []
        return {
            "id": data["id"],
            "name": data["name"],
            "state": data["state"],
            "created": data["created"],
            "flagged": len(findings),
        }

    # ---- the three stages ---------------------------------------------------------------------------
    def create(self, name: str, files: list[dict[str, str]], owner: dict[str, str]) -> dict[str, Any]:
        name = re.sub(r"[\x00-\x1f]", "", name).strip()[:80] or "Untitled review"
        inv = ingest.discover(files)
        if not inv.files:
            raise ContractError("Nothing to review: no readable text files were provided.")
        now = datetime.now(UTC)
        pid = f"p{now:%Y%m%d%H%M%S}{secrets.token_hex(2)}"
        data: dict[str, Any] = {
            "id": pid,
            "name": name,
            "agent_id": _slug(name),
            "owner": owner,
            "created": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "state": "discovered",
            "inventory": self._inventory_json(inv),
            "auto_findings": [],
            "draft": None,
            "draft_notes": [],
            "confirmed": None,
            "findings": [],
        }
        # Automatic flags: review what the files already say for certain (servers, pins, dependencies, an
        # AEGIS manifest if one is present) before any model is involved.
        try:
            partial = validate_manifest(ingest.compose_manifest(data["agent_id"], name, inv, None))
            data["partial"] = partial.model_dump(mode="json")
            data["auto_findings"] = [f.model_dump(mode="json") for f in review(partial)]
            if inv.manifest is not None:
                data["draft"] = partial.model_dump(mode="json")
                data["draft_notes"] = ["An AEGIS manifest was found in the files; it is used as the draft."]
                data["state"] = "drafted"
        except ContractError as exc:
            data["inventory"]["notes"].append(f"The automatic check could not run: {exc.message}")
        with self._lock:
            self._save(data)
            (self._dir(pid) / "files.json").write_text(
                json.dumps([{"path": f.path, "text": f.text} for f in inv.files]), encoding="utf-8"
            )
        return data

    @staticmethod
    def _inventory_json(inv: ingest.Inventory) -> dict[str, Any]:
        return {
            "files": [{"path": f.path, "kind": f.kind, "hidden": f.hidden} for f in inv.files],
            "skills": inv.skills,
            "servers": inv.servers,
            "dependencies": inv.dependencies,
            "has_prompt": bool(inv.prompt),
            "hidden": inv.hidden,
            "notes": inv.notes,
        }

    def _inventory(self, pid: str) -> ingest.Inventory:
        raw = json.loads((self._dir(pid) / "files.json").read_text(encoding="utf-8"))
        return ingest.discover(raw)  # already redacted; discovering again is cheap and deterministic

    def draft(self, pid: str, owner: str, llm: LLMClient) -> dict[str, Any]:
        data = self._load(pid, owner)
        if data["state"] == "confirmed":
            raise ContractError(
                "This review is already confirmed.", hint="Start a new review to draft again."
            )
        inv = self._inventory(pid)
        draft, notes = ingest.draft_with_model(inv, llm)
        manifest = ingest.compose_manifest(data["agent_id"], data["name"], inv, draft)
        try:
            validate_manifest(manifest)
        except ContractError as exc:
            notes.append(f"The draft needs a fix before it can be confirmed: {exc.message}")
        data.update({"draft": manifest, "draft_notes": notes, "state": "drafted"})
        with self._lock:
            self._save(data)
        return data

    def confirm(self, pid: str, owner: str, manifest: dict[str, Any]) -> dict[str, Any]:
        data = self._load(pid, owner)
        manifest = {**manifest, "agent_id": data["agent_id"]}
        checked = validate_manifest(manifest)
        findings = review(checked)
        data.update(
            {
                "confirmed": checked.model_dump(mode="json"),
                "findings": [f.model_dump(mode="json") for f in findings],
                "state": "confirmed",
                "confirmed_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            }
        )
        with self._lock:
            self._save(data)
        return data

    def get(self, pid: str, owner: str) -> dict[str, Any]:
        return self._load(pid, owner)

    def delete(self, pid: str, owner: str) -> None:
        """Remove a review and its stored (redacted) files. Only the owner can delete it."""
        self._load(pid, owner)
        d = self._dir(pid)
        with self._lock:
            for child in d.iterdir():
                if child.is_file():
                    child.unlink()
            d.rmdir()

    @staticmethod
    def view(data: dict[str, Any]) -> dict[str, Any] | None:
        """The description in the same shape as a demo agent, so the canvas can show it: the confirmed one, or
        before confirmation the facts found in the files (marked preliminary)."""
        confirmed = data.get("confirmed")
        manifest = confirmed or data.get("partial")
        if not manifest:
            return None
        text = yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True)
        return {
            "agent_id": data["agent_id"],
            "split": "project",
            "registered": False,
            "project": True,
            "preliminary": not confirmed,
            "manifest": manifest,
            "manifest_path": f"{data['name']}, {'confirmed description' if confirmed else 'facts found in the files'}",
            "manifest_text": text,
            "lines": line_index(text),
            "findings": data.get("findings", []) if confirmed else data.get("auto_findings", []),
            "results": [],
            "policies": [],
        }

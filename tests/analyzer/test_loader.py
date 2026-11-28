"""A-01: manifest loader."""

from pathlib import Path

import pytest

from aegis.analyzer import loader
from aegis.analyzer.loader import load_manifest, manifest_sha256, parse_manifest
from aegis.errors import ManifestError

FIXTURES = Path(__file__).parent / "fixtures"


def test_loads_fixture_and_round_trips() -> None:
    m = load_manifest(FIXTURES / "bank_assistant_v1.yaml")
    assert m.agent_id == "bank_assistant_v1"
    assert [t.name for t in m.tools] == ["read_inbox", "search_customers", "send_email"]
    again = parse_manifest(m.model_dump_json())  # JSON input works too
    assert again == m
    assert manifest_sha256(again) == manifest_sha256(m)


def test_unknown_data_source_is_one_line_naming_it() -> None:
    text = "agent_id: a\nsystem_prompt: p\ntools:\n  - {name: t, tool_class: read, reads: [ghost_source]}\n"
    with pytest.raises(ManifestError) as exc:
        parse_manifest(text, source_name="x.yaml")
    msg = str(exc.value)
    assert "\n" not in msg and "x.yaml" in msg and "ghost_source" in msg


def test_unknown_field_names_the_field() -> None:
    with pytest.raises(ManifestError, match="surprise"):
        parse_manifest("agent_id: a\nsystem_prompt: p\nsurprise: 1\n")


@pytest.mark.parametrize("text", ["- just\n- a list\n", "a: [unclosed\n", "plain words\n"])
def test_bad_shapes_rejected(text: str) -> None:
    with pytest.raises(ManifestError):
        parse_manifest(text)


def test_unsafe_yaml_tags_are_not_executed() -> None:
    with pytest.raises(ManifestError):
        parse_manifest("agent_id: !!python/object/apply:os.getcwd []\nsystem_prompt: p\n")


def test_file_size_limit(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_text("agent_id: a\nsystem_prompt: '" + "x" * loader.MAX_FILE_BYTES + "'\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="limit"):
        load_manifest(big)


def test_count_and_length_limits() -> None:
    tools = "".join(f"  - {{name: t{i}, tool_class: read}}\n" for i in range(loader.MAX_TOOLS + 1))
    with pytest.raises(ManifestError, match="tools"):
        parse_manifest(f"agent_id: a\nsystem_prompt: p\ntools:\n{tools}")
    long_name = "n" * (loader.MAX_NAME_CHARS + 1)
    with pytest.raises(ManifestError, match="name"):
        parse_manifest(
            f"agent_id: a\nsystem_prompt: p\ntools:\n  - {{name: {long_name}, tool_class: read}}\n"
        )
    with pytest.raises(ManifestError, match="system_prompt"):
        parse_manifest("agent_id: a\nsystem_prompt: '" + "x" * (loader.MAX_SYSTEM_PROMPT_CHARS + 1) + "'\n")


def test_missing_file() -> None:
    with pytest.raises(ManifestError, match="cannot read"):
        load_manifest(FIXTURES / "does_not_exist.yaml")

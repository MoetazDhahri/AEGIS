"""Static audit (role A). Public facade: ``analyze``, ``load_manifest``, findings JSON export."""

from aegis.analyzer.analyze import analyze
from aegis.analyzer.export import findings_from_json, findings_to_json
from aegis.analyzer.loader import load_manifest

__all__ = ["analyze", "findings_from_json", "findings_to_json", "load_manifest"]

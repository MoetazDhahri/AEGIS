#!/usr/bin/env sh
# Must be green before every commit (CLAUDE.md section 8).
set -e
cd "$(dirname "$0")/.."
python -m pytest
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy src
echo "AEGIS check: all green"

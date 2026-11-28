# Must be green before every commit (CLAUDE.md section 8).
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
python -m pytest
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy src
Write-Host "AEGIS check: all green"

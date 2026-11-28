# Installs the repo's git hooks (pre-commit, commit-msg). Run once per clone.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
git config core.hooksPath scripts/hooks
Write-Host "Hooks installed (core.hooksPath = scripts/hooks)."
Write-Host "Set AEGIS_ROLE to A, B or C in your shell or .env, otherwise the ownership check will refuse your commit."

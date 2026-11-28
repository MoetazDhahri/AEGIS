#!/usr/bin/env sh
# Installs the repo's git hooks (pre-commit, commit-msg). Run once per clone.
set -e
cd "$(dirname "$0")/.."
git config core.hooksPath scripts/hooks
chmod +x scripts/hooks/pre-commit scripts/hooks/commit-msg
echo "Hooks installed (core.hooksPath = scripts/hooks)."
echo "Set AEGIS_ROLE to A, B or C in your shell or .env, otherwise the ownership check will refuse your commit."

# AEGIS — Infrastructure: environments, Docker, CI, hooks, releases

**Status:** CI (`ci.yml`) runs on every pull request since PR #1. The Windows artifacts were built and published locally on 2026-11-29 (D-050); no Docker image has been built locally, the Actions release workflow has not run, and hooks are installed only where someone ran `scripts/install_hooks.ps1`. The user asked for that one build; do not rebuild without a fresh request (`DECISIONS.md` D-050).

Principle: infrastructure is **packaging and policy enforcement**, not the security boundary. The boundary is R6 (mock tools in code), checked by tests.

## 1. Environments
| Environment | OS | Purpose | Python/Node | LLM |
|---|---|---|---|---|
| Developer machine | Windows 11 (PowerShell) | everyday work | Python ≥ 3.11 in `.venv`; Node 20+ only for the extension | `fake` by default; `live`/`record` with a key in `.env` |
| Docker (compose) | Linux container (Debian slim) | reproducible demo, offline replay, checks | Python 3.12 | `live` profile or `offline` (replay) |
| CI | GitHub-hosted ubuntu + windows | tests, lint, types, ownership, docker/extension build checks | Python 3.11 & 3.12, Node 20 | `fake` only; no secrets |
| Demo laptop | Windows | live pitch + fallback | exe or venv | `live` with key, or `replay` with the packed cache |
Everything must run on Windows 11 + PowerShell **and** in the Linux container (no bash-only or Windows-only code in `src/`).

## 2. Repository automation
| File | Role | Owner |
|---|---|---|
| `scripts/check.ps1` / `check.sh` | the one local gate: pytest, ruff check, ruff format --check, mypy | C |
| `scripts/hooks/pre-commit` | runs `check_ownership.py --staged`, ruff, format check, mypy, pytest | C |
| `scripts/hooks/commit-msg` | enforces `<type>(<area>): <summary>` | C |
| `scripts/install_hooks.ps1` / `.sh` | `git config core.hooksPath scripts/hooks` (once per clone) | C |
| `scripts/check_ownership.py` | R10 enforcement for hooks and CI | C |
| `.gitattributes` | `eol=lf` so Windows and Linux agree (and `ruff format` passes on both) | C |
Hooks are opt-in per clone (`install_hooks`); **CI repeats the same checks** so skipping hooks cannot bypass them.

### 2.1 Ownership check (R10)
- Local: role from `AEGIS_ROLE`. CI: role from the PR branch prefix: `a/`, `b/`, `c/` = that role; `gov/` = governance edits (CLAUDE.md, docs/, plans/, root tests); `contract/` = governance + frozen contracts (`contracts.py`, `ports.py`, `docs/CONTRACTS.md`).
- Path classes: owned by A/B/C · `shared` (anyone may edit: `docs/DECISIONS.md`, `plans/STATUS.md`, `docs/CONTRACT_CHANGES.md`) · `frozen` · `governance` · `unowned` (always a violation; ask the user).
- Overrides (humans only): `AEGIS_GOVERNANCE_EDIT=1`, `AEGIS_CONTRACT_CHANGE=1` (only after the protocol in CLAUDE.md §5). AI agents must not set these on their own.

## 3. Docker
### 3.1 Image design (`Dockerfile`, multi-stage)
- Base `python:3.12-slim-bookworm`, **pinned by digest** in the Dockerfile (`ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:…`, resolved from the registry on 2026-11-28, D-014). Refresh it deliberately with `docker buildx imagetools inspect python:3.12-slim-bookworm` and say so in the commit.
- `runtime` stage: non-root user `aegis` (uid/gid 10001), `pip install .` (non-editable) from `pyproject.toml` + `src/`, copies `eval_data/` and `data/`, entrypoint `aegis`, state under `/state` (`AEGIS_HOME=/state/.aegis`, `AEGIS_CACHE_DIR=/state/.aegis_cache`). No `.env`, no `.git`, no tests inside (`.dockerignore`).
- `dev` stage: adds `.[dev]`, tests, scripts, docs; default command `python -m pytest -q`.
- Dependency versions: `constraints.txt` (repo root, owned by C) pins every Python dependency; it was resolved in a clean **Python 3.11** venv (the oldest supported version). CI, Docker and the release job install with `pip install -c constraints.txt …`; packages a platform does not need are ignored. Still open under D-014: hash pinning and a scheduled refresh.

### 3.2 Compose profiles (`docker-compose.yml`)
| Service / profile | Network | LLM mode | Mounts | Use |
|---|---|---|---|---|
| `aegis` / `live` | default bridge (outbound HTTPS for the provider) | from `.env` | named volume `aegis_state` → `/state`; `./evidence`; `./runs` | normal runs |
| `aegis-offline` / `offline` | **`network_mode: none`** | forced `replay` | `aegis_state`; `./.aegis_cache` → `/replay-cache` **read-only**; `./evidence`; `./runs` | fallback demo without internet |
| `check` / `check` | `none` | forced `fake` | none | `pytest` in the dev stage |
Hardening on all services: `user 10001`, `read_only: true`, `tmpfs /tmp`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit 256`, `mem_limit 2g`. No privileged mode, no Docker socket, no host network.
Commands (**for later; not run**):
```powershell
docker compose --profile check   run --rm check          # offline tests
docker compose --profile live    run --rm aegis doctor    # needs .env
docker compose --profile offline run --rm aegis-offline eval --split dev
```
Notes: on Linux hosts create `evidence/` and `runs/` first and make them writable by uid 10001 (Docker Desktop on Windows handles this). The container's outbound network is a convenience for the LLM client only; the agents inside are mock and have no network code (R6), so the container is not what makes the demo safe.

## 4. CI (`.github/workflows/ci.yml`)
Triggers: push to `main`, every pull request. `permissions: contents: read`. `concurrency` cancels superseded runs. Global env `AEGIS_LLM_MODE=fake`. **No secrets, no live model calls, no `pull_request_target`.**
| Job | Does | Fails when |
|---|---|---|
| `python` (matrix: ubuntu/windows × 3.11/3.12) | `pip install -c constraints.txt -e ".[dev]"`, `ruff check src tests scripts`, `ruff format --check`, `mypy src`, `pytest` | any step fails |
| `ownership` (PRs only) | `check_ownership.py --range origin/<base>...HEAD --role-from-branch <head>` | a file outside the branch role's ownership changed, or the branch prefix is not `a/ b/ c/ gov/ contract/` |
| `docker` | builds `runtime` and `dev`, runs `aegis version` with `--network none`, runs the `check` service | build or tests fail (note: needs `aegis version` — present in the scaffold) |
| `extension` | `npm ci`, `npm test`, `npm run package` in `extension/` | TypeScript errors, unit test failure, packaging error |
Action pinning: every third-party action is pinned to a **full commit SHA**, with the tag in a comment (D-014). Branch protection (set in GitHub settings by the repo admin, not in code): require `python`, `ownership`, `docker`, `extension` to pass; require PR review by the CODEOWNER; no force pushes to `main`.

## 5. Release (`.github/workflows/release.yml`)
Trigger: tag `v*` (or manual dispatch for a dry run). Jobs: `exe` (windows-latest: `pip install ".[build]"`, `packaging/build_exe.ps1`, smoke test inside the script), `vsix` (ubuntu: `npm ci`, `npm test`, `npm run package`), `landing` (assembles `downloads/` + `checksums.txt` + `index.html` via `scripts/build_landing.py`), `github-release` (tags only; the **only** job with `contents: write`; uploads the files). Details and the local procedure: `DISTRIBUTION.md`. Versioning: `aegis.__version__` (`src/aegis/__init__.py`) and `extension/package.json` `version` must match before tagging (checked manually until a script exists — D-018).

## 6. Secrets handling
- Local: `.env` (gitignored, denied to AI agents). CI: none needed. Docker: `env_file: .env` at runtime only. Release: the default `GITHUB_TOKEN` only.
- If a key is ever committed: revoke it at the provider first, then rewrite history; never "just delete the file".

## 7. Backups and evidence retention
`evidence/` is committed and is the record of results. Keep a zip of the final `evidence/`, the packed replay cache (`scripts/pack_cache.py`, with its `.sha256`) and the recorded demo video on the demo laptop **and** one USB stick before the pitch.

## 8. Troubleshooting (for agents and humans)
| Symptom | Cause | Fix |
|---|---|---|
| `Ownership violations for role X` | edited a path you do not own | revert it; file a `REQ-xxx`; or use the right branch prefix |
| `AEGIS_ROLE is not set` | hook cannot tell your role | set `AEGIS_ROLE` (A/B/C); ask the user if unknown |
| `LLMReplayMissError` | prompt/seed/model changed since recording | re-record (`AEGIS_LLM_MODE=record`) and disclose |
| `ScopeError` | target not registered / manifest changed / non-loopback host | `aegis targets register …`; never bypass |
| `EvaluationIntegrityError` | `SPLIT.lock` mismatch or dirty held-out inputs | stop; ask (R8) |
| Docker: permission denied on `/app/runs` | host dir owned by root on Linux | `chown 10001:10001 runs evidence` |
| `ruff format --check` fails only on Windows CI | CRLF files | `.gitattributes` + re-checkout; fix line endings |

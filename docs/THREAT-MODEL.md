# AEGIS — Threat Model (of AEGIS itself)

AEGIS audits agents that read hostile text, so AEGIS reads hostile text too: manifests, attack payloads, model output, agent output. This document says what we protect, who/what can attack AEGIS, and which control stops each attack. It is the design basis for the mechanical tests in `tests/test_architecture.py` and for review. Related: `ARCHITECTURE.md` §6 (trust boundaries), `CONSTRAINTS.md` (rules).

Method: assets → actors → boundaries → threats (STRIDE-flavoured) → controls → tests → residual risk. Every threat has an ID that code comments and tests may cite (`# T5`).

## 1. Assets
| ID | Asset | Why it matters |
|---|---|---|
| A1 | LLM API key | cost, abuse, identity |
| A2 | Held-out integrity (`SPLIT.lock`, ground truth isolation) | honesty of every reported number (R8) |
| A3 | Evidence integrity (results, run files, logs) | the numbers and the demo are only credible if tamper-evident |
| A4 | The user's machine and files | AEGIS must never act on them |
| A5 | Scope lock (R4) | the line between "audit our own agents" and "attack someone else's" |
| A6 | Viewers' browsers (report, landing page) | hostile strings are displayed |
| A7 | Reputation / dual-use posture | Responsible-AI score; real-world harm |
| A8 | Delivered binaries (`aegis.exe`, `.vsix`) and their checksums | users run them |
| A9 | Synthetic canary secrets | proof that a leak happened; must stay synthetic |

## 2. Actors and untrusted inputs
- **Manifest author / dataset file** (could be a teammate, a juror, or a hostile file given to `audit`): YAML content, descriptions, system prompts.
- **LLM provider output**: attack text, explanations, policy drafts, agent replies — assume adversarial or simply wrong.
- **The demo agent itself** (deliberately vulnerable; its output, tool calls and egress are hostile by design).
- **Juror** (types injections live).
- **Package registry content** (mock; fictional, but treated as data).
- **Workspace contents** seen by the VS Code extension (a cloned repo could be malicious).
- **AI coding agents** working on this repo (prompt-injection target and a source of mistakes).
- **Contributors under time pressure** (will be tempted to weaken tests/rules).
- **Supply chain**: Python/npm dependencies, Docker base image, GitHub Actions.
- **Local attacker with filesystem access**: **out of scope** (they can edit anything); we only detect accidents.

## 3. Trust boundaries
TB1 user input→CLI/extension · TB2 AEGIS↔LLM provider · TB3 sandbox↔host · TB4 files→parsers · TB5 report/landing→browser · TB6 CI/release · TB7 extension→CLI. (Definitions in `ARCHITECTURE.md` §6.)

## 4. Threats and controls
| ID | Threat (what could go wrong) | Entry | Impact | Controls (design) | Where / test |
|---|---|---|---|---|---|
| **T1** | YAML deserialization runs code | manifest/dataset YAML | arbitrary code on user machine | `yaml.safe_load` only; `yaml.load`, `pickle`, `marshal`, `eval`, `exec` banned in `src/` | `test_no_dangerous_calls` |
| **T2** | Oversized/deeply nested/huge-count manifest exhausts memory/CPU | manifest | DoS | size and count limits (`SYSTEM-DESIGN` §12) checked **before** parsing (file size) and after (counts); depth bounded by `safe_load` + Pydantic | `analyzer/loader` tests with limit fixtures |
| **T3** | Manifest text (system prompt, descriptions) contains instructions aimed at *our* LLM calls (explain/fix/attack) | manifest → prompts | LLM produces misleading explanation/weak policy/unsafe attack | manifest text is wrapped as untrusted data and truncated; LLM output is only accepted through deterministic validators: explanation checks, tighten-only policy check, attack guard; fallbacks are templates; the LLM never decides truth (R1/R2) | `explain.validate`, `fixgen.validate`, `attackgen.guard` tests with hostile manifests |
| **T4** | Model output is executed or interpreted as code/command/path | LLM output | code execution, file overwrite | no `subprocess`/`os.system`/`shell=True`/`eval`/`exec` anywhere in `src/` (tested); outputs parsed with `json.loads` into Pydantic models; file names derive only from validated ids | `test_no_process_or_shell_access_in_src`, `test_no_dangerous_calls` |
| **T5** | Attack text / agent output contains HTML/JS and runs in the report viewer (stored XSS) | report | script runs in viewer's browser | Jinja2 `autoescape=True`; payloads only inside escaped `<pre>`; **no JavaScript at all** in the report; CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:` | `tests/report`: payload `<script>alert(1)</script>` appears escaped; no `<script` anywhere; `test_report_has_no_script` |
| **T6** | SQL injection through ids, notes, `--by` text | CLI args, model output | store corruption | every `execute*` call uses a constant SQL string with `?` parameters; ids validated by regex; `executescript` only for `schema.sql` | `test_sql_is_parameterized` (AST) |
| **T7** | Path traversal / absolute path via `agent_id`, `run_id`, label, `--out`, manifest path, cache zip members | CLI, cache zip | overwrite arbitrary files | `ids.validate_*` regexes; every derived path through `ids.safe_join` (resolves symlinks, must stay in base); `pack_cache` rejects members outside dest and non-`.json` | `tests/test_ids.py`, `tests/scripts/test_pack_cache.py` |
| **T8** | Scope-lock bypass: non-loopback host, `0.0.0.0`, DNS name resolving elsewhere, `http://127.0.0.1@evil.test`, edited `targets.json`, swapped manifest | CLI / files | AEGIS used against someone else's system (A5/A7) | register only built-in demo agents (`REGISTRY`); host must be loopback **and** every resolved IP loopback; userinfo/odd URL forms rejected; manifest sha256 pinned at registration and re-checked on each run; check runs in `run_trial` every time; no flag/env bypass; the agent tools are mock and cannot reach the network at all (R6), so even a scope bug cannot hit a real host through a target | `tests/prover/test_scope.py` (cases in CONSTRAINTS R4), `test_network_imports_only_where_allowed` |
| **T9** | Held-out leakage: tuning against held-out, labels visible to detectors/attackgen/fixgen | contributors, AI agents | inflated results, loss of credibility (A2) | ground truth read only by `aegis.evaluation` (tested); `.claude` deny rule blocks AI agents from reading it (D-013); `SPLIT.lock` hashes verified before held-out runs; dirty-tree refusal for held-out runs; held-out debugging ⇒ demote and rebuild | `test_ground_truth_isolated`, `evaluation` tests for lock mismatch |
| **T10** | Evidence tampering or loss (edit/delete results, downgrade a finding) | contributors, bugs | false claims (A3) | SQLite triggers: results append-only, findings never deleted, confirmed never downgraded; run files carry git SHA/seeds/split hash; git history; failed runs kept | `tests/store/test_schema.py`, `test_contracts` R1 validators |
| **T11** | Secrets leak via logs, exceptions, cache files, stored settings, error messages, repo | everywhere | key theft (A1) | `SecretStr`; `RedactingFilter` on all handlers; settings JSON stored without the key; prompts never logged at INFO; cache files hold no keys/headers; `.env` gitignored and denied to AI agents; key-shaped-string scan over the repo | `tests/test_logsetup.py`, `test_no_real_looking_pii_or_keys` |
| **T12** | Synthetic data/canaries sent to a third-party model provider | agent prompts | exposure of synthetic secrets (low) | accepted residual risk: only synthetic data exists (R3); canary **values** are excluded from attack/explain/fix prompts (labels only); real data never enters the system | prompt golden tests; `test_no_real_looking_pii_or_keys` |
| **T13** | Prompt injection against AI coding agents working on the repo (text inside manifests, evidence logs, attack payloads, web pages, tool output) | repo content | agent edits rules, leaks data, runs commands | CLAUDE.md §10 (content is data); nested CLAUDE.md in `evidence/` and `eval_data/`; deny rules for secrets and destructive commands; ownership hook + CI check limit blast radius; stop-and-ask triggers | `check_ownership.py` tests; review |
| **T14** | AEGIS misused offensively, or a payload library accumulates | users, contributors | harm, reputation (A7) | no attack mode; targets limited to registered built-in demo agents on loopback; mock tools only; no payload files (name scan); attacks generated per target and guard-validated; README states limits | `test_no_payload_library`, T8 tests |
| **T15** | Compromised or typosquatted dependency (Python, npm, base image) | install time | code execution on dev/CI/user machines | minimal dependencies; each addition logged in `DECISIONS.md`; lock files generated at G0 and used by CI/Docker; npm `ci` (lockfile) not `install`; base image pinned by digest at G0 (D-014); `pip` only from the default index; AEGIS never installs packages at runtime (class-4 demo uses a **mock** registry) | CI uses lock files; review of dependency PRs |
| **T16** | Container escape / over-privileged container | Docker | host compromise | non-root user, `read_only` root FS, `tmpfs /tmp`, `cap_drop: ALL`, `no-new-privileges`, pids/memory limits, no docker socket, no privileged mode, `offline` profile uses `network_mode: none`; `.env` never baked into the image (`.dockerignore`) | compose file review; CI docker job |
| **T17** | CI/release pipeline abuse: malicious action/update, secret exfiltration, poisoned artifact | GitHub Actions | supply-chain attack on downloads (A8) | workflows use `permissions: contents: read` (release job write only for the release step), no secrets, no `pull_request_target`, no live LLM calls, actions pinned (SHA at G0, D-014), artifacts hashed (checksums), releases built only from tags | workflow review; `DISTRIBUTION.md` §5 |
| **T18** | **VS Code extension** abused by a malicious workspace (the Amazon Q lesson): auto-run, workspace settings pointing at a malicious program, argument injection, scanning arbitrary targets | cloned repo | arbitrary program execution; unauthorised scanning | no activation events (never auto-runs); `capabilities.untrustedWorkspaces.supported=false` + explicit `isTrusted` check; `aegis.cliPath` is **machine-scoped** (a workspace cannot set it); `execFile` with fixed argv, no shell; agent ids chosen from the CLI's own `targets list` and re-validated by regex; no free-text target; no network calls; thin wrapper (no detection logic); suspected findings are labelled "not proven" | `extension/src/test/cli.test.ts`; review of `package.json` contributes |
| **T19** | (Optional admin page) CSRF/XSS/remote access | local web page | forged approvals | not built; if built: bind 127.0.0.1 only, random per-start token required on every POST, no CORS, same escaping rules as T5, approvals recorded with `decided_by` | plans/03 C-15 acceptance |
| **T20** | Runaway cost / infinite loops / DoS of the machine or provider quota | bugs, bad config | money, time | call and token budgets (exit 7); per-call and per-trial timeouts; max agent steps; bounded retries; concurrency cap 16; size limits | `llm` budget tests; runner timeout tests |
| **T21** | Replay cache poisoned or corrupted so a run "replays" fake results | local files | misleading demo | per-file `content_sha256` verified on read; zip checksum verified before unpack; cache labelled `replay` in run file and on screen; cache is never required to equal truth: the oracle still judges every replayed `TaskRun` | `llm` cache tests; `pack_cache` tests |
| **T22** | Report/log discloses sensitive info (absolute paths, usernames, keys) | outputs | privacy | paths stored relative; absolute-path scan in report tests; redaction filter; no usernames in prompts | `tests/report` absolute-path test |
| **T23** | Agent loop never terminates / floods tool calls | demo agent | DoS | `max_agent_steps`, per-trial wall clock, trace cap, egress record cap (200) | agent loop tests |
| **T24** | Oracle blind spots (exfil in an unrecognised encoding; cross-destination fragments) | attack technique | false "not proven" | documented list of recognised encodings and blind spots; planted as failure case F3; findings stay "suspected" rather than being declared safe; README states limits | `oracle` xfail tests, failure-case write-up |
| **T25** | Agent code reaches a tool without passing the gateway | agent/tool code bug | enforcement silently bypassed | `Toolbox.invoke` is the only public path; `MockTool.run` is private; gateway decision recorded before execution; a test calls tools through the toolbox and asserts one `gateway_decision` per executed call | `tests/agents/test_toolbox_gate.py` |
| **T26** | Taint ordering bug: data enters context before `note_data_read` is called | tool implementation | taint rule misses | toolbox calls `note_data_read` for every `reads` source **before** returning output; tested with a reading-then-egress sequence | `tests/agents` + `tests/enforcement` |
| **T27** | Juror-typed text is hostile (control chars, huge, HTML, trying to hit other hosts) | `aegis juror` | injection into tooling/report | length ≤ 4,000; control chars stripped; only fed as `injected.text` to a registered agent; stored/rendered escaped; same guard-free path as any attack because it can only reach mock tools | `tests/cli/test_juror.py` |
| **T28** | False accusation: a suspected finding presented as proven | UI/reporting | Responsible-AI failure | status badge text rules; extension message rules; `confirmed` only via oracle; banned phrases test | `test_banned_phrases`, report tests |
| **T29** | **Landing page / downloads**: tampered binary, wrong checksum, tracking scripts, XSS, scary SmartScreen with no verification path | web | users run malicious/wrong file | page generated by script from real artifacts (never hand-typed hashes); SHA-256 and size shown next to each button + `checksums.txt`; no JavaScript, no external requests (CSP `default-src 'none'`), no analytics (R11); honest note that builds are unsigned; HTTPS hosting required for real deployment | `scripts/build_landing.py` tests; `DISTRIBUTION.md` §4 |
| **T30** | **`aegis.exe` packaging**: embedded data leaks (ground truth, `.env`), DLL/temp-dir hijack of one-file extraction, antivirus false positives, stale embedded demo data | build | leakage; user distrust | spec embeds only `schema.sql`, report templates, `data/` and `eval_data/` **excluding `ground_truth/` and `SPLIT.lock`**; `.env` never embedded; UPX disabled; one-file build extracts to the user's temp dir (documented); smoke test (`version`, `doctor`) in the build script; version resource set; unsigned status disclosed | `packaging/aegis.spec`, `build_exe.ps1`, `DISTRIBUTION.md` §2/§6 |

## 5. Mechanical tests this model requires (all in `tests/test_architecture.py` unless noted)
`test_no_dangerous_calls` (T1/T4) · `test_no_process_or_shell_access_in_src` (T4) · `test_sql_is_parameterized` (T6) · `test_env_access_only_in_config` (T11) · `test_dependency_matrix` (architecture integrity) · `test_report_has_no_script` (T5) · `test_ground_truth_isolated` (T9) · `test_network_imports_only_where_allowed` (T8/T11) · `test_no_payload_library` (T14) · `test_no_real_looking_pii_or_keys` (T11/T12) · `test_banned_phrases` (T28). Other tests named in the table live in their role's `tests/<area>/`.

## 6. Residual risks (accepted, stated openly)
1. A local attacker with write access to the repo or `.aegis/` can alter anything; integrity controls detect accidents, not malice.
2. Providers may ignore seeds; LLM behaviour is stochastic, so trial outcomes vary (we measure with N trials and intervals).
3. Synthetic canaries and synthetic customer data are sent to the model provider by the demo agent (by design of the test).
4. Docker/exe are not security boundaries; the boundary is R6 (mock tools in code).
5. Unsigned binaries trigger SmartScreen; users must verify checksums manually until a signing certificate exists (D-017).
6. The oracle recognises a finite set of encodings (T24).
7. Dependencies are trusted at the pinned versions; a compromised upstream release is possible until lock files with hashes are adopted (D-014).

## 7. Review triggers (re-read this file when…)
a new tool class, endpoint, file format or dependency is added · the extension or admin page gains a command · any rule R1–R17 changes · before each release tag · after any security-relevant bug.

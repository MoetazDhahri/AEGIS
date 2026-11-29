# AEGIS — Distribution: the .exe, the VS Code extension, the landing page

Requested by the user (2026-11-28): the application as an `.exe`, a VS Code extension, a landing page with download buttons, and everything needed to build them. Instruction that followed: **do not build anything for now; document it.** The build files exist in the repo. On 2026-11-29 the user asked to build and ship all of them: GitHub release `v0.1.0` carries the Studio installer, the CLI `.exe` and the VSIX, and the landing page links to those assets with published SHA-256 values (D-050). The builds are **unsigned** (see §6).

Deviation note: the concept PDF ranks the VS Code extension as optional and "built only after the CLI works end to end", and does not mention an `.exe` or a landing page. This work is added at the user's request (DECISIONS D-015). The PDF's constraints still apply: the extension requires workspace trust, never scans automatically, attacks only registered local targets, and ships as signed releases (signing not yet possible, see §6). It remains a thin wrapper: it must not become the product before the CLI works end to end (gate G4 stays the quality gate for *what it shows*).

## 1. What "the application as an .exe" means here
`aegis.exe` is the **command-line program frozen into one Windows executable** (console application, Windows x64). It is the same program as `aegis` from `pip install`: same code, same commands (`CLI-SPEC.md`), same rules. It is **not** a graphical desktop app; the visual output is the static HTML report (`aegis report`) and the VS Code extension's Problems panel. A GUI app is **not** planned (ask the user before adding one).
What ships inside: the `aegis` package, `store/schema.sql`, report templates (when they exist), `data/`, and `eval_data/` **without** `ground_truth/` and `SPLIT.lock`. What does not ship: `.env`, tests, docs, `.git`, any key, any cache.
Runtime state goes to `AEGIS_HOME` (default `.aegis` in the current directory), never inside the extraction folder.

## 2. Building the exe (executed 2026-11-29)
Files: `packaging/entry.py` (one-line entry), `packaging/aegis.spec` (PyInstaller spec), `packaging/build_exe.ps1` (driver). Prerequisites: Windows 10/11 x64, Python ≥ 3.11, `pip install ".[build]"` (adds PyInstaller; recorded in DECISIONS D-016).
Built output: `dist/exe/aegis-0.1.0-windows-x64.exe`, 27,958,768 bytes, SHA-256 `ae915d54587ab6952be26059a51c7b2381d9aa1ce64b892a837de32d9214737a`. The driver's smoke tests (`aegis.exe version`, `aegis.exe doctor`) both passed. The release also publishes the same bytes as `aegis.exe`, so a CLI user can put one file on `PATH` without renaming it.
```powershell
.\.venv\Scripts\Activate.ps1
pip install ".[build]"
powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1
```
What the script does, in order: read `aegis.__version__` → write `packaging/version_info.txt` (Windows file-version resource; generated, gitignored) → run PyInstaller with the spec (`--clean`, onefile, console, UPX **off**) → move the result to `dist\exe\aegis-<version>-windows-x64.exe` → **smoke test**: `aegis.exe version` and `aegis.exe doctor` must both exit 0 → write `aegis-<version>-windows-x64.exe.sha256`. Any failure aborts with a non-zero exit.
Properties and caveats (be honest in the landing page and README):
- One-file builds unpack to a temporary folder on each start (slightly slower start; antivirus products sometimes flag unsigned one-file executables). UPX is disabled to reduce false positives.
- The exe is **unsigned** until a certificate exists (§6).
- Any new data file the program reads at run time must be added to `datas` in `aegis.spec`, otherwise it will be missing in the exe (the spec already lists `schema.sql`, report templates, `data/`, `eval_data/` minus labels).
- If a new dependency uses dynamic imports, add it to `hiddenimports` and re-run the smoke test.

## 3. VS Code extension
Files: `extension/package.json`, `tsconfig.json`, `src/extension.ts`, `src/cli.ts` (pure helpers), `src/test/cli.test.ts`, `.vscodeignore`, `.gitignore`, `README.md`, `package-lock.json` (generated; commit it for `npm ci`).
Behaviour: four commands (Check Setup, Run Audit, Open Last Report, Clear Findings). *Run Audit* calls `aegis targets list --json`, lets the user pick a **registered** agent (QuickPick), runs `aegis audit <id> --json`, and shows each finding in the Problems panel on the manifest file (`CLI-SPEC.md` §4). Suspected findings are labelled "suspected, not proven".
Safety design (each line is a control in `THREAT-MODEL.md` T18): no `activationEvents` (never auto-runs) · `untrustedWorkspaces.supported = false` and an explicit `workspace.isTrusted` check · `aegis.cliPath` is **machine-scoped** (a workspace cannot override it) · `execFile` with a fixed argument array, **no shell** · agent ids come from the CLI and are re-validated with `^[a-z][a-z0-9_]{0,47}$` · no network calls · no telemetry.
Build procedure (executed 2026-11-29):
```powershell
cd extension
npm ci          # uses package-lock.json
npm test        # tsc + node --test (12 tests on the pure helpers)
npm run package # tsc + vsce package --no-dependencies --skip-license --allow-missing-repository  -> aegis-audit-<version>.vsix
```
Built output: `aegis-audit-0.1.0.vsix`, 9,901 bytes, SHA-256 `9f22ec8edf2550090d7c2d13f705f7f7921111c29795c76ebd311046f2df3b3a`; all 12 tests passed and the VSIX installed into a temporary extensions folder (`code --install-extension ... --extensions-dir <temp>`).
Install (users): `code --install-extension aegis-audit-<version>.vsix`; if `aegis` is not on PATH set **AEGIS: Cli Path** in *user* settings.
Open items: `publisher` is the placeholder `aegis-local` (pick the real publisher id before any Marketplace publication); license undecided (D-017, hence `--skip-license`); Marketplace publication is **not** planned — distribution is the `.vsix` file from the landing page. The extension's commands `targets list` and `audit` only work once role C implements them (C-07); `doctor` and `version` already work.

## 4. Landing page
Files: `landing/index.template.html`, `landing/style.css`, `landing/favicon.svg`, plus the admin demo in `landing/admin.template.html` and `landing/admin.css`; generator `scripts/build_landing.py`; tests in `tests/scripts/test_scripts.py` (`test_landing_*`).
Design: one static page, **no JavaScript, no analytics, no external requests** (CSP `default-src 'none'; style-src 'self'; img-src 'self'`), system fonts, light/dark via `prefers-color-scheme`, works at 320 px width, keyboard-focusable buttons. Sections: hero with two download buttons ("Download for Windows (.exe)", "Download VS Code extension (.vsix)"), install steps with the checksum command, a table of file name / size / **SHA-256**, "How it works" (4 steps), "What it will not do" (limits), footer disclaimer. Copy follows R14 (no "safe/secure/guaranteed").
The linked **admin demo** (`admin.html`) is generated at the same time. It reads the newest `dev` and `heldout` run files from `evidence/results/` and renders a fleet table, an agentic-triage queue grouped by policy, and the highest-severity confirmed finding. Every value is computed and HTML-escaped; the page says it is not the live admin service, holds no company data and waits for a person's approval. With no run file it renders an empty state instead of inventing numbers.
How it is produced:
```powershell
python scripts\build_landing.py --exe-dir dist\exe --vsix-dir dist\vsix --out dist\landing
# optional absolute links for real hosting:
python scripts\build_landing.py --exe-dir dist\exe --vsix-dir dist\vsix --out dist\landing --base-url https://<your-host>/aegis/
# optional different run files for the admin demo:
python scripts\build_landing.py --exe-dir dist\exe --vsix-dir dist\vsix --out dist\landing --results-dir evidence\results
# hosted build without binaries in git (what Render runs):
python scripts\build_landing.py --exe-dir dist\exe --vsix-dir dist\vsix --setup-dir dist\installer --out site --allow-missing --release-json landing\release.json
```
Rules enforced by the script: finds **exactly one** `aegis-*-windows-x64.exe` and one `*.vsix` (or fails; `--allow-missing` renders a disabled "not built yet" button instead); copies them into `downloads/`; computes **real** SHA-256 and size; writes `downloads/checksums.txt`; refuses to leave any `{{placeholder}}` unreplaced; derives the version from the exe file name. It never invents a hash, a size, or a URL. With `--release-json`, a manifest produced by `scripts/record_release.py` supplies hosted names, sizes and hashes, so a build machine without `dist/` can render enabled links to the GitHub release. The admin demo never invents a row or a count. Download links point at release `v0.1.0` in the public `MoetazDhahri/AEGIS-downloads` mirror (the source repo is private; its release is not linked from the site).
Hosting requirements when deployed: HTTPS only; serve `downloads/` as attachments; keep `checksums.txt` next to the files; no tracking. The live Render static site satisfies these; the deployment stays manual (`autoDeploy: false` in `render.yaml`).

## 5. Release procedure (executed manually 2026-11-29)
1. Gate: all tests green, `docs/CONTRACT_CHANGES.md` hashes current, README Disclosures complete, version bumped in `src/aegis/__init__.py` **and** `extension/package.json`.
2. Tag `vX.Y.Z` on `main` → `release.yml` builds the exe (Windows runner), the vsix (Linux runner), assembles the landing site, and (tags only) creates a GitHub Release containing the exe, vsix and `checksums.txt`.
3. Download the artifacts on a clean Windows machine, verify checksums against `checksums.txt`, run `aegis.exe doctor`, install the vsix, run *AEGIS: Check Setup*.
4. Publish the landing page and verify the links and hashes shown match the release assets.
Local alternative to step 2: run §2, §3, §4 in that order. For `v0.1.0` we built locally, created the release with `gh release create`, and let Render rebuild from `landing/release.json`; the Actions workflow itself was not run (C-23).

## 6. Signing and trust (honest status)
- **Not code-signed.** Authenticode signing needs a certificate we do not have (cost, identity verification). Windows SmartScreen may warn; the landing page says so and shows checksums as the verification path. Plan when a certificate exists: sign `aegis.exe` with `signtool` in the `exe` job (certificate in a protected environment secret), timestamp it, and update §6 and the landing page note.
- `.vsix` is unsigned (Marketplace signing is not applicable to sideloaded files).
- GitHub build provenance attestations (`actions/attest-build-provenance`) are a possible later addition (D-018).
- The PDF's "ships as signed releases" is therefore **not met yet**; do not claim it anywhere.

## 7. Download readiness (status 2026-11-29)
- CLI end to end: **yes** (G4).
- Held-out numbers: **yes** (G5; two stored runs).
- README disclosures: **yes**.
- Checksums published: **yes** (landing page + `checksums.txt`).
- Limits stated: **yes**.
- Landing copy reviewed against R14: **yes** (no "safe", "secure" or "guaranteed").
- License: **not decided** (D-017). The binaries are published as an unsigned hackathon evaluation build, not as a licensed product release; do not describe them as signed or licensed.
- Code signing: **not done** (§6); SmartScreen may warn.
Verdict: the three downloads are live for evaluation. Signing, licensing and the Actions release workflow remain open.

# AEGIS Audit for VS Code

AEGIS has two sides. This extension is the quiet one. **AEGIS Studio** is the visible one.

**Quiet side (this extension).** In a trusted workspace that contains AEGIS manifests:
- When you save a registered agent's manifest, it runs the static audit in the background with the standard wording (`aegis audit <agent> --json --no-llm`). It never calls a model, never runs an attack, and sends nothing anywhere.
- Findings appear as squiggles on the manifest line they point at (the action at the end of the route) and in the Problems panel.
- The status bar shows a count. Click it to open Studio.

**Visible side (AEGIS Studio).** Run **AEGIS: Open Studio** or click the status bar. The extension starts `aegis studio`, checks that the address it prints is `127.0.0.1` with a one-time key, and opens it in your browser. Studio is a conversation plus a canvas: map, prove, fix, re-test and approve, with the graph, the manifest, every stored trial replayed step by step, the policy and the report. Proving, fixing and re-testing start only from Studio or the command line, never from this extension.

Commands: **Open Studio**, **Check Setup** (`aegis doctor`), **Run Audit**, **Open Last Report**, **Clear Findings**.

## Safety design
- It activates only in a workspace that contains `eval_data/**/*.yaml`, and does nothing unless the workspace is **trusted**.
- **AEGIS: Audit On Save** is an application setting (on by default) that a workspace cannot change. Turn it off to keep the extension fully manual.
- The path to `aegis.exe` is a **machine-scoped** setting, so a project cannot redirect it.
- Programs are started with fixed argument lists and no shell, and only for agents the command line itself lists as registered. You cannot type a target address into it.
- The extension makes no network calls. Studio, when you open it, listens on `127.0.0.1` only and needs the one-time key; it stops when VS Code closes.
- Suspected findings are labelled "suspected, not proven". Only the oracle in the command line can mark a finding confirmed.

## Install
1. Install `aegis.exe` and check its SHA-256 (see the download page).
2. `code --install-extension aegis-audit-<version>.vsix`
3. If `aegis` is not on your PATH, set **AEGIS: Cli Path** in your user settings.

## Build from source
```powershell
cd extension
npm ci
npm test
npm run package   # writes aegis-audit-<version>.vsix
```

License: not yet decided (see docs/DECISIONS.md D-016).

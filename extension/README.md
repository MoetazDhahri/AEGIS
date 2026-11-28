# AEGIS Audit for VS Code

A thin wrapper around the local AEGIS command line (`aegis.exe`). It adds four commands to the Command Palette:

- **AEGIS: Check Setup** runs `aegis doctor`.
- **AEGIS: Run Audit** lets you pick an agent that is already registered with AEGIS, runs the audit, and shows findings in the Problems panel.
- **AEGIS: Open Last Report** opens the static HTML report from the last audit.
- **AEGIS: Clear Findings**.

## Safety design
- It never runs on its own. There are no activation events; nothing happens until you run a command.
- It needs a **trusted workspace** and refuses to run otherwise.
- The path to `aegis.exe` is a **machine-scoped** setting, so a project cannot redirect it.
- It starts the program with a fixed argument list, with no shell, and only for agents the command line itself lists as registered. You cannot type a target address into it.
- It makes no network calls and sends nothing anywhere.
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

import { ChildProcess, execFile, spawn } from "node:child_process";
import * as vscode from "vscode";
import {
  AuditJson,
  buildAuditArgs,
  buildQuietAuditArgs,
  buildStudioArgs,
  buildTargetsArgs,
  agentIdFromManifestPath,
  diagnosticMessage,
  findingLine,
  parseAudit,
  parseStudioUrl,
  parseTargets,
  severityRank,
  statusText,
} from "./cli";

// Two sides of one product:
// - Quiet side (this extension): in a trusted workspace that has AEGIS manifests, saving a registered agent's
//   manifest runs the static audit with the standard wording (`--no-llm`): no model call, no attack, nothing
//   leaves the machine. Results land as squiggles on the right manifest lines and a count in the status bar.
// - Visible side (AEGIS Studio): the full workbench, opened on demand. It is the `aegis studio` process,
//   served on 127.0.0.1 only; the address it prints is validated before it is opened.
// Rules kept (docs/THREAT-MODEL.md T18, CLAUDE.md R4/R5/R11): workspace trust required; machine-scoped CLI path;
// execFile/spawn with fixed argument arrays and no shell; agent ids come from `aegis targets list` and are
// re-validated; proving, fixing and re-testing are never started from here; no telemetry.

const TIMEOUT_MS = 10 * 60 * 1000;
const QUIET_DEBOUNCE_MS = 800;
let lastReport: string | undefined;
let studio: ChildProcess | undefined;
let studioUrl: string | undefined;

function cliPath(): string {
  return vscode.workspace.getConfiguration("aegis").get<string>("cliPath", "aegis");
}

function quietEnabled(): boolean {
  return vscode.workspace.getConfiguration("aegis").get<boolean>("auditOnSave", true);
}

function requireTrust(): boolean {
  if (vscode.workspace.isTrusted) {
    return true;
  }
  void vscode.window.showWarningMessage("AEGIS only runs in a trusted workspace. Trust this folder first if you want to use it.");
  return false;
}

function runCli(args: string[], out: vscode.OutputChannel): Promise<string> {
  return new Promise((resolve, reject) => {
    out.appendLine(`> ${cliPath()} ${args.join(" ")}`);
    execFile(cliPath(), args, { timeout: TIMEOUT_MS, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (stderr) {
        out.appendLine(stderr.trimEnd());
      }
      if (err) {
        const code = (err as NodeJS.ErrnoException).code === "ENOENT" ? "AEGIS command line not found. Install aegis.exe and set aegis.cliPath." : err.message;
        reject(new Error(code));
        return;
      }
      resolve(stdout);
    });
  });
}

function startStudio(out: vscode.OutputChannel): Promise<string> {
  if (studio && studioUrl && studio.exitCode === null) {
    return Promise.resolve(studioUrl);
  }
  return new Promise((resolve, reject) => {
    out.appendLine(`> ${cliPath()} ${buildStudioArgs().join(" ")}`);
    const child = spawn(cliPath(), buildStudioArgs(), { windowsHide: true, shell: false, stdio: ["ignore", "pipe", "pipe"] });
    studio = child;
    let buffer = "";
    const timer = setTimeout(() => reject(new Error("AEGIS Studio did not start within 20 seconds.")), 20_000);
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk: string) => {
      if (studioUrl) {
        return;
      }
      buffer += chunk;
      if (!buffer.includes("\n")) {
        return;
      }
      clearTimeout(timer);
      try {
        studioUrl = parseStudioUrl(buffer);
        resolve(studioUrl);
      } catch (e) {
        child.kill();
        reject(e as Error);
      }
    });
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string) => out.append(chunk));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(new Error((err as NodeJS.ErrnoException).code === "ENOENT" ? "AEGIS command line not found. Install aegis.exe and set aegis.cliPath." : err.message));
    });
    child.on("exit", () => {
      studio = undefined;
      studioUrl = undefined;
    });
  });
}

export function activate(context: vscode.ExtensionContext): void {
  const out = vscode.window.createOutputChannel("AEGIS");
  const diagnostics = vscode.languages.createDiagnosticCollection("aegis");
  const bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 40);
  bar.command = "aegis.openStudio";
  context.subscriptions.push(out, diagnostics, bar);

  const latest = new Map<string, AuditJson>();

  function refreshBar(): void {
    const all = [...latest.values()].flatMap((r) => r.findings);
    const s = statusText(all);
    bar.text = `$(shield) ${s.text}`;
    bar.tooltip = s.tooltip;
    bar.show();
  }

  async function applyAudit(result: AuditJson, fallbackUri?: vscode.Uri): Promise<void> {
    latest.set(result.agent_id, result);
    let uri = fallbackUri;
    if (!uri) {
      const matches = await vscode.workspace.findFiles(`**/eval_data/**/${result.agent_id}.yaml`, "**/node_modules/**", 1);
      uri = matches[0] ?? vscode.Uri.file(result.manifest_path);
    }
    let text = "";
    try {
      text = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString("utf8");
    } catch {
      text = "";
    }
    diagnostics.set(uri, result.findings.map((f) => {
      const line = findingLine(text, f.path);
      const width = text.split(/\r?\n/)[line]?.length ?? 1;
      const sev = severityRank(f.severity);
      const level = sev === "error" ? vscode.DiagnosticSeverity.Error : sev === "warning" ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
      const d = new vscode.Diagnostic(new vscode.Range(line, 0, line, Math.max(1, width)), diagnosticMessage(f), level);
      d.source = "AEGIS";
      d.code = f.finding_id;
      return d;
    }));
    refreshBar();
  }

  // ---- quiet side: audit on save -------------------------------------------------------------------
  let registered: string[] = [];
  const pending = new Map<string, NodeJS.Timeout>();

  async function loadTargets(): Promise<void> {
    try {
      registered = parseTargets(await runCli(buildTargetsArgs(), out));
    } catch (e) {
      registered = [];
      out.appendLine(`AEGIS: could not list registered agents: ${(e as Error).message}`);
    }
  }

  function quietAudit(doc: vscode.TextDocument): void {
    if (!vscode.workspace.isTrusted || !quietEnabled()) {
      return;
    }
    const agentId = agentIdFromManifestPath(doc.uri.fsPath, registered);
    if (!agentId) {
      return;
    }
    clearTimeout(pending.get(agentId));
    pending.set(agentId, setTimeout(async () => {
      pending.delete(agentId);
      bar.text = "$(sync~spin) AEGIS";
      try {
        await applyAudit(parseAudit(await runCli(buildQuietAuditArgs(agentId), out)), doc.uri);
      } catch (e) {
        out.appendLine(`AEGIS: background audit of ${agentId} stopped: ${(e as Error).message}`);
        refreshBar();
      }
    }, QUIET_DEBOUNCE_MS));
  }

  if (vscode.workspace.isTrusted) {
    void loadTargets().then(refreshBar);
  }
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(quietAudit),
    vscode.workspace.onDidGrantWorkspaceTrust(() => void loadTargets().then(refreshBar)),
  );

  // ---- commands --------------------------------------------------------------------------------------
  context.subscriptions.push(
    vscode.commands.registerCommand("aegis.openStudio", async () => {
      if (!requireTrust()) {
        return;
      }
      try {
        const url = await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Window, title: "AEGIS: starting Studio" },
          () => startStudio(out),
        );
        await vscode.env.openExternal(vscode.Uri.parse(url, true));
      } catch (e) {
        void vscode.window.showErrorMessage(`AEGIS: ${(e as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("aegis.doctor", async () => {
      if (!requireTrust()) {
        return;
      }
      try {
        out.show(true);
        out.appendLine(await runCli(["doctor"], out));
      } catch (e) {
        void vscode.window.showErrorMessage(`AEGIS: ${(e as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("aegis.audit", async () => {
      if (!requireTrust()) {
        return;
      }
      try {
        await loadTargets();
        if (registered.length === 0) {
          void vscode.window.showInformationMessage("No agents are registered with AEGIS yet. Register one in Studio or with `aegis targets register`.");
          return;
        }
        const agentId = await vscode.window.showQuickPick(registered, { title: "AEGIS: choose a registered agent to audit" });
        if (!agentId) {
          return;
        }
        const result = parseAudit(await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Window, title: `AEGIS: auditing ${agentId}` },
          () => runCli(buildAuditArgs(agentId), out),
        ));
        lastReport = result.report_path;
        await applyAudit(result);
      } catch (e) {
        void vscode.window.showErrorMessage(`AEGIS: ${(e as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("aegis.openReport", async () => {
      if (!requireTrust()) {
        return;
      }
      if (!lastReport) {
        void vscode.commands.executeCommand("aegis.openStudio");
        return;
      }
      await vscode.env.openExternal(vscode.Uri.file(lastReport));
    }),

    vscode.commands.registerCommand("aegis.clearFindings", () => {
      diagnostics.clear();
      latest.clear();
      refreshBar();
    }),
  );
}

export function deactivate(): void {
  // Studio is the only process this extension may leave running; stop it with the editor.
  if (studio && studio.exitCode === null) {
    studio.kill();
  }
}

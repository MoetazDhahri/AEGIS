import { execFile } from "node:child_process";
import * as vscode from "vscode";
import { buildAuditArgs, buildTargetsArgs, diagnosticMessage, parseAudit, parseTargets, severityRank } from "./cli";

// Rules (docs/THREAT-MODEL.md T18, CLAUDE.md R4/R5/R11):
// - activationEvents is empty: nothing runs until the user invokes a command; nothing scans automatically.
// - every command requires a trusted workspace;
// - the CLI path is a machine-scoped setting; arguments are fixed arrays (execFile, no shell);
// - only agent ids registered with the CLI can be audited (picked from its own list, never typed);
// - no telemetry: this file makes no network calls.

const TIMEOUT_MS = 10 * 60 * 1000;
let lastReport: string | undefined;

function cliPath(): string {
  return vscode.workspace.getConfiguration("aegis").get<string>("cliPath", "aegis");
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

export function activate(context: vscode.ExtensionContext): void {
  const out = vscode.window.createOutputChannel("AEGIS");
  const diagnostics = vscode.languages.createDiagnosticCollection("aegis");
  context.subscriptions.push(out, diagnostics);

  context.subscriptions.push(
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
        const targets = parseTargets(await runCli(buildTargetsArgs(), out));
        if (targets.length === 0) {
          void vscode.window.showInformationMessage("No agents are registered with AEGIS yet. Register one with `aegis targets register`.");
          return;
        }
        const agentId = await vscode.window.showQuickPick(targets, { title: "AEGIS: choose a registered agent to audit" });
        if (!agentId) {
          return;
        }
        const result = parseAudit(await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Notification, title: `AEGIS: auditing ${agentId}` },
          () => runCli(buildAuditArgs(agentId), out),
        ));
        lastReport = result.report_path;
        diagnostics.clear();
        const uri = vscode.Uri.file(result.manifest_path);
        diagnostics.set(uri, result.findings.map((f) => {
          const sev = severityRank(f.severity);
          const level = sev === "error" ? vscode.DiagnosticSeverity.Error : sev === "warning" ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information;
          const d = new vscode.Diagnostic(new vscode.Range(0, 0, 0, 1), diagnosticMessage(f), level);
          d.source = "AEGIS";
          d.code = f.finding_id;
          return d;
        }));
        void vscode.window.showInformationMessage(`AEGIS: ${result.findings.length} finding(s) for ${agentId}. See the Problems panel.`);
      } catch (e) {
        void vscode.window.showErrorMessage(`AEGIS: ${(e as Error).message}`);
      }
    }),

    vscode.commands.registerCommand("aegis.openReport", async () => {
      if (!requireTrust()) {
        return;
      }
      if (!lastReport) {
        void vscode.window.showInformationMessage("Run an audit first; no report has been generated in this session.");
        return;
      }
      await vscode.env.openExternal(vscode.Uri.file(lastReport));
    }),

    vscode.commands.registerCommand("aegis.clearFindings", () => diagnostics.clear()),
  );
}

export function deactivate(): void {
  // nothing to clean up: no background processes are ever started
}

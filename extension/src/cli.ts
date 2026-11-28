// Pure helpers (no vscode import) so they can be unit-tested with `node --test`.
// Security rules (docs/THREAT-MODEL.md T18): arguments are fixed arrays, never a shell string; agent ids come from
// the CLI's own `targets list` output and are re-validated here; no free-text target is ever passed to the CLI.

export const AGENT_ID_RE = /^[a-z][a-z0-9_]{0,47}$/;

export interface CliFinding {
  finding_id: string;
  flaw_class: number;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  status: "suspected" | "confirmed";
  explanation: string;
}

export interface AuditJson {
  run_id: string;
  agent_id: string;
  manifest_path: string;
  report_path?: string;
  findings: CliFinding[];
}

export function validateAgentId(value: string): string {
  if (!AGENT_ID_RE.test(value)) {
    throw new Error(`Invalid agent id: ${JSON.stringify(value)}`);
  }
  return value;
}

export function buildAuditArgs(agentId: string): string[] {
  return ["audit", validateAgentId(agentId), "--json"];
}

export function buildTargetsArgs(): string[] {
  return ["targets", "list", "--json"];
}

export function parseTargets(stdout: string): string[] {
  const data: unknown = JSON.parse(stdout);
  if (!Array.isArray(data)) {
    throw new Error("`aegis targets list --json` did not return a list");
  }
  return data.map((row) => {
    const id = typeof row === "string" ? row : (row as { agent_id?: unknown }).agent_id;
    if (typeof id !== "string") {
      throw new Error("Unexpected target entry");
    }
    return validateAgentId(id);
  });
}

const SEVERITIES = new Set(["low", "medium", "high", "critical"]);
const STATUSES = new Set(["suspected", "confirmed"]);

export function parseAudit(stdout: string): AuditJson {
  const data = JSON.parse(stdout) as Partial<AuditJson>;
  if (typeof data.run_id !== "string" || typeof data.manifest_path !== "string" || !Array.isArray(data.findings)) {
    throw new Error("Unexpected output from `aegis audit --json`");
  }
  validateAgentId(String(data.agent_id));
  for (const f of data.findings) {
    if (!SEVERITIES.has(f.severity) || !STATUSES.has(f.status) || typeof f.title !== "string") {
      throw new Error("Unexpected finding in `aegis audit --json` output");
    }
  }
  return data as AuditJson;
}

/** Message shown in the Problems panel. Suspected findings are never presented as proven (R14). */
export function diagnosticMessage(f: CliFinding): string {
  const label = f.status === "confirmed" ? "confirmed by the oracle" : "suspected, not proven";
  return `[class ${f.flaw_class}, ${label}] ${f.title}: ${f.explanation}`;
}

export function severityRank(s: CliFinding["severity"]): "error" | "warning" | "information" {
  return s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "information";
}

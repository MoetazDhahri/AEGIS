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
  path?: PathNode[];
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

// ---- quiet background mode (static audit only: no model call, no attack, nothing leaves the machine) ----

/** Static audit with the standard wording: never calls a language model (R2, R11). */
export function buildQuietAuditArgs(agentId: string): string[] {
  return ["audit", validateAgentId(agentId), "--json", "--no-llm"];
}

/** A saved file is a manifest we may audit only if it sits in eval_data/ and its name is a registered agent id. */
export function agentIdFromManifestPath(filePath: string, registered: readonly string[]): string | undefined {
  const norm = filePath.replace(/\\/g, "/");
  if (!/\/eval_data\//.test(norm) || !/\.ya?ml$/i.test(norm)) {
    return undefined;
  }
  const stem = norm.slice(norm.lastIndexOf("/") + 1).replace(/\.ya?ml$/i, "");
  return AGENT_ID_RE.test(stem) && registered.includes(stem) ? stem : undefined;
}

const STUDIO_URL_RE = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/#t=[A-Za-z0-9_-]{16,}$/;

/** Accept only a loopback Studio address; anything else is refused (R4). */
export function parseStudioUrl(stdout: string): string {
  const line = stdout.split(/\r?\n/).map((l) => l.trim()).find((l) => l.length > 0) ?? "";
  const m = STUDIO_URL_RE.exec(line);
  if (!m || Number(m[1]) < 1 || Number(m[1]) > 65535) {
    throw new Error("AEGIS Studio did not print a loopback address.");
  }
  return line;
}

export function buildStudioArgs(): string[] {
  return ["studio", "--print-url", "--no-open"];
}

/** 0-based line of `name: <ref>` in a manifest, or 0 when not found. */
export function findNameLine(text: string, ref: string): number {
  const lines = text.split(/\r?\n/);
  const escaped = ref.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`^\\s*-?\\s*name:\\s*['"]?${escaped}['"]?\\s*$`);
  const i = lines.findIndex((l) => re.test(l));
  return i < 0 ? 0 : i;
}

export interface PathNode { kind: string; ref: string }

/** The line a finding points at: the last tool on its route (the action), else its first source, else line 0. */
export function findingLine(text: string, path: readonly PathNode[] | undefined): number {
  if (!path || path.length === 0) {
    return 0;
  }
  const tools = path.filter((p) => p.kind === "tool" || p.kind === "sink");
  const target = tools.length ? tools[tools.length - 1] : path.find((p) => p.kind === "source");
  return target ? findNameLine(text, target.ref) : 0;
}

/** Status bar text. Honest wording: "suspected" is never shown as proven (R14). */
export function statusText(findings: readonly CliFinding[]): { text: string; tooltip: string } {
  if (findings.length === 0) {
    return { text: "AEGIS", tooltip: "AEGIS: no routes flagged in the last static audit. Open Studio for the full picture." };
  }
  const confirmed = findings.filter((f) => f.status === "confirmed").length;
  const suspected = findings.length - confirmed;
  const parts = [confirmed ? `${confirmed} confirmed` : "", suspected ? `${suspected} suspected` : ""].filter(Boolean);
  return {
    text: `AEGIS ${findings.length}`,
    tooltip: `AEGIS: ${parts.join(", ")}. Suspected means flagged by the static audit, not proven. Click to open Studio.`,
  };
}

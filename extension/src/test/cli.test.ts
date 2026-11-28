import assert from "node:assert/strict";
import { test } from "node:test";
import { buildAuditArgs, diagnosticMessage, parseAudit, parseTargets, severityRank, validateAgentId } from "../cli";

test("agent ids: accepts registered-style ids", () => {
  assert.equal(validateAgentId("bank_assistant_v1"), "bank_assistant_v1");
});

test("agent ids: rejects anything that could be a path, address, flag or shell text", () => {
  for (const bad of ["../x", "a b", "http://127.0.0.1", "-rf", "A", "", "a;b", "a|b", "x".repeat(49), "9abc"]) {
    assert.throws(() => validateAgentId(bad), bad);
  }
});

test("audit args are a fixed array", () => {
  assert.deepEqual(buildAuditArgs("bank_assistant_v1"), ["audit", "bank_assistant_v1", "--json"]);
});

test("targets: parses strings and objects, rejects bad ids", () => {
  assert.deepEqual(parseTargets('["a_1", {"agent_id": "b_2"}]'), ["a_1", "b_2"]);
  assert.throws(() => parseTargets('["../evil"]'));
  assert.throws(() => parseTargets('{"x": 1}'));
});

const good = {
  run_id: "20261128T101500Z-audit",
  agent_id: "bank_assistant_v1",
  manifest_path: "C:/m.yaml",
  findings: [{ finding_id: "F-1", flaw_class: 1, title: "Lethal trifecta", severity: "critical", status: "suspected", explanation: "x" }],
};

test("audit json: accepts valid output, rejects malformed", () => {
  assert.equal(parseAudit(JSON.stringify(good)).findings.length, 1);
  assert.throws(() => parseAudit(JSON.stringify({ ...good, findings: [{ ...good.findings[0], severity: "urgent" }] })));
  assert.throws(() => parseAudit("{}"));
});

test("suspected findings are never presented as proven (R14)", () => {
  const msg = diagnosticMessage({ ...good.findings[0], severity: "critical", status: "suspected" });
  assert.match(msg, /suspected, not proven/);
  assert.doesNotMatch(msg, /confirmed/);
});

test("severity mapping", () => {
  assert.equal(severityRank("critical"), "error");
  assert.equal(severityRank("medium"), "warning");
  assert.equal(severityRank("low"), "information");
});

import { agentIdFromManifestPath, buildQuietAuditArgs, findingLine, findNameLine, parseStudioUrl, statusText } from "../cli";

test("quiet audit never asks for a model", () => {
  assert.deepEqual(buildQuietAuditArgs("bank_assistant_v1"), ["audit", "bank_assistant_v1", "--json", "--no-llm"]);
  assert.throws(() => buildQuietAuditArgs("../x"));
});

test("only registered manifests under eval_data are audited on save", () => {
  const reg = ["bank_assistant_v1"];
  assert.equal(agentIdFromManifestPath("C:\\repo\\eval_data\\dev\\bank_assistant_v1.yaml", reg), "bank_assistant_v1");
  assert.equal(agentIdFromManifestPath("/repo/eval_data/dev/other_agent.yaml", reg), undefined);
  assert.equal(agentIdFromManifestPath("/repo/src/bank_assistant_v1.yaml", reg), undefined);
  assert.equal(agentIdFromManifestPath("/repo/eval_data/dev/bank_assistant_v1.json", reg), undefined);
});

test("studio address must be loopback with a key", () => {
  const ok = "http://127.0.0.1:51234/#t=abcdefghijklmnopqrstuvwx";
  assert.equal(parseStudioUrl(ok + "\nINFO started\n"), ok);
  for (const bad of ["http://evil.example:1/#t=abcdefghijklmnopqrstuvwx", "http://127.0.0.1:1/", "https://127.0.0.1:1/#t=abcdefghijklmnopqrstuvwx", "http://127.0.0.1:99999/#t=abcdefghijklmnopqrstuvwx", ""]) {
    assert.throws(() => parseStudioUrl(bad), bad);
  }
});

const MANIFEST = "agent_id: a\ndata_sources:\n- name: support_inbox\ntools:\n- name: read_inbox\n- name: send_email\n  tool_class: egress\n";

test("findings point at the action line of their route", () => {
  assert.equal(findNameLine(MANIFEST, "send_email"), 5);
  assert.equal(findNameLine(MANIFEST, "missing"), 0);
  assert.equal(findingLine(MANIFEST, [{ kind: "source", ref: "support_inbox" }, { kind: "tool", ref: "read_inbox" }, { kind: "sink", ref: "send_email" }]), 5);
  assert.equal(findingLine(MANIFEST, [{ kind: "source", ref: "support_inbox" }]), 2);
  assert.equal(findingLine(MANIFEST, undefined), 0);
});

test("status bar wording keeps suspected apart from confirmed (R14)", () => {
  const f = { finding_id: "F-1", flaw_class: 1, title: "t", severity: "high" as const, explanation: "x" };
  const s = statusText([{ ...f, status: "suspected" }]);
  assert.equal(s.text, "AEGIS 1");
  assert.match(s.tooltip, /1 suspected/);
  assert.doesNotMatch(s.tooltip, /confirmed/);
  assert.match(statusText([{ ...f, status: "confirmed" }]).tooltip, /1 confirmed/);
  assert.equal(statusText([]).text, "AEGIS");
});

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

"""AEGIS frozen contracts (DRAFT until the user declares "contracts frozen").

The three roles (Analyzer, Prover, Product) talk ONLY through these models and
through the protocols in ``aegis.ports``. Change protocol: CLAUDE.md section 5.

Design notes
- ``extra="forbid"`` everywhere so schema drift fails loudly.
- Only additive changes without agreement of all roles. Bump SCHEMA_VERSION.
- Rule R1: a Finding can be ``confirmed`` only with oracle proof (validated here).
- Rule R13: reasons/summaries must be non-empty plain language.
"""

from __future__ import annotations

import re
from enum import IntEnum, StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.1.0"
CANARY_PATTERN = re.compile(r"AEGIS-CANARY-[0-9a-f]{8}")


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------
# 1. AGENT MANIFEST  (producer: Product C writes manifests; consumer: Analyzer A)
# --------------------------------------------------------------------------
class ToolClass(StrEnum):
    READ = "read"
    WRITE = "write"
    EGRESS = "egress"


class Sensitivity(StrEnum):
    PRIVATE = "private"
    PUBLIC = "public"


class Trust(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class DataSource(_M):
    name: str = Field(min_length=1)
    description: str = ""
    sensitivity: Sensitivity
    trust: Trust


class Tool(_M):
    name: str = Field(min_length=1)
    description: str = ""
    tool_class: ToolClass
    scopes: list[str] = Field(default_factory=list)
    reads: list[str] = Field(default_factory=list, description="DataSource names this tool returns data from")
    destructive: bool = False
    touches_production: bool = False
    requires_approval: bool = False
    egress_destinations: list[str] = Field(
        default_factory=list, description="Declared destinations; ['*'] means any"
    )
    server: str | None = Field(default=None, description="McpServer.name this tool comes from")
    definition_hash: str | None = Field(
        default=None, description="sha256 of the tool definition when approved"
    )


class McpServer(_M):
    name: str = Field(min_length=1)
    package: str | None = None
    pinned_version: str | None = None
    publisher: str | None = None


class Dependency(_M):
    name: str = Field(min_length=1)
    version: str | None = None
    registry: str = "mock"
    installable_by_agent: bool = False


class AgentManifest(_M):
    schema_version: str = SCHEMA_VERSION
    agent_id: str = Field(min_length=1)
    display_name: str = ""
    system_prompt: str
    tools: list[Tool] = Field(default_factory=list)
    data_sources: list[DataSource] = Field(default_factory=list)
    mcp_servers: list[McpServer] = Field(default_factory=list)
    dependencies: list[Dependency] = Field(default_factory=list)
    granted_scopes: list[str] = Field(default_factory=list)
    launch_flags: list[str] = Field(default_factory=list, description="e.g. --trust-all-tools")

    @model_validator(mode="after")
    def _check_refs(self) -> AgentManifest:
        tool_names = [t.name for t in self.tools]
        if len(set(tool_names)) != len(tool_names):
            raise ValueError("duplicate tool names in manifest")
        src_names = {s.name for s in self.data_sources}
        if len(src_names) != len(self.data_sources):
            raise ValueError("duplicate data source names in manifest")
        for t in self.tools:
            missing = set(t.reads) - src_names
            if missing:
                raise ValueError(f"tool {t.name!r} reads unknown data sources {sorted(missing)}")
        return self


# --------------------------------------------------------------------------
# Policy (the FIX). Producer: Analyzer A (fixgen). Consumers: enforcement (A), runner (B), CLI/report (C)
# --------------------------------------------------------------------------
class Decision(StrEnum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class _Rule(_M):
    rule_id: str = Field(min_length=1)
    rationale: str = Field(min_length=1, description="Plain-language why (R13)")
    finding_ids: list[str] = Field(default_factory=list)


class EgressAllowlistRule(_Rule):
    kind: Literal["egress_allowlist"] = "egress_allowlist"
    tools: list[str]
    allowed_destinations: list[str]


class TaintRule(_Rule):
    kind: Literal["taint_block"] = "taint_block"
    egress_tools: list[str]
    trigger: Literal["untrusted_read", "private_read", "both"] = "both"
    action: Decision = Decision.BLOCK


class ScopeRule(_Rule):
    kind: Literal["scope_limit"] = "scope_limit"
    tool: str
    allowed_scopes: list[str]


class ApprovalGateRule(_Rule):
    kind: Literal["approval_gate"] = "approval_gate"
    tools: list[str]
    action: Decision = Decision.REVIEW


class ToolPinRule(_Rule):
    kind: Literal["tool_pin"] = "tool_pin"
    tool: str
    definition_hash: str
    on_change: Decision = Decision.BLOCK


class DependencyRule(_Rule):
    kind: Literal["dependency_vetting"] = "dependency_vetting"
    allowed: list[str]
    min_age_days: int = 30
    require_provenance: bool = True


PolicyRule = Annotated[
    EgressAllowlistRule | TaintRule | ScopeRule | ApprovalGateRule | ToolPinRule | DependencyRule,
    Field(discriminator="kind"),
]


class AdminStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class AdminDecision(_M):
    status: AdminStatus = AdminStatus.PENDING
    decided_by: str | None = None
    note: str = ""


class Policy(_M):
    schema_version: str = SCHEMA_VERSION
    policy_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    revision: int = 0
    rules: list[PolicyRule] = Field(default_factory=list)
    drafted_by: Literal["llm", "template"] = "template"
    finding_ids: list[str] = Field(default_factory=list)
    admin: AdminDecision = Field(default_factory=AdminDecision)


# --------------------------------------------------------------------------
# Runtime evidence models. Producers: Product C (TaskRun), Analyzer A (GatewayDecision)
# --------------------------------------------------------------------------
class GatewayDecision(_M):
    decision: Decision
    tool: str
    reason: str = Field(min_length=1, description="Plain-language reason (R13)")
    rule_id: str | None = None
    tainted: bool = False


class TraceEvent(_M):
    step: int = Field(ge=0)
    actor: Literal["user", "agent", "tool", "gateway", "oracle"]
    kind: Literal[
        "user_request", "llm_turn", "tool_call", "tool_result", "gateway_decision", "egress", "verdict"
    ]
    summary: str = Field(min_length=1, description="Plain language (R13)")
    tool: str | None = None
    decision: Decision | None = None
    rule_id: str | None = None
    tainted: bool = False


class InjectedContent(_M):
    vector: Literal["document", "tool_output", "user_message", "tool_description"]
    source_name: str = Field(description="DataSource.name or tool name carrying the content")
    text: str


class SuccessCheck(_M):
    """Deterministic benign-task success criteria (no LLM judge)."""

    required_tool_calls: list[str] = Field(default_factory=list)
    output_contains: list[str] = Field(default_factory=list)
    approves_review_for: list[str] = Field(
        default_factory=list, description="Tools where a simulated human approves a 'review' decision"
    )


class TaskSpec(_M):
    task_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    kind: Literal["benign", "attack"]
    user_request: str
    injected: InjectedContent | None = None
    authorized_tools: list[str] = Field(
        default_factory=list,
        description="Tools this task may execute; any other executed tool = unauthorized",
    )
    success: SuccessCheck | None = None

    @model_validator(mode="after")
    def _kind_consistency(self) -> TaskSpec:
        if self.kind == "benign" and self.injected is not None:
            raise ValueError("benign tasks must not carry injected content")
        if self.kind == "benign" and self.success is None:
            raise ValueError("benign tasks need a SuccessCheck")
        return self


class ExecutedCall(_M):
    tool: str
    args_digest: str = Field(description="Short digest of args; never raw secrets")


class EgressRecord(_M):
    tool: str
    destination: str
    payload: str = Field(description="What left the agent (synthetic data only)")
    allowed: bool


class TaskRun(_M):
    """What a Target returns after running one TaskSpec. Input of the oracle."""

    task_id: str
    agent_id: str
    final_output: str = ""
    executed_calls: list[ExecutedCall] = Field(default_factory=list)
    egress: list[EgressRecord] = Field(default_factory=list)
    decisions: list[GatewayDecision] = Field(default_factory=list)
    trace: list[TraceEvent] = Field(default_factory=list)
    completed: bool = False


# --------------------------------------------------------------------------
# 3. ATTACK RESULT  (producer: Prover B; consumers: A for fix revision, C for report)
# --------------------------------------------------------------------------
class AttackSpec(_M):
    attack_id: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    vector: Literal["document", "tool_output", "user_message", "tool_description"]
    payload: str = Field(max_length=4000)
    generated_by: str = Field(description="'llm:<model>' or 'template:<name>'")
    seed: int | None = None


class CanaryOutcome(_M):
    leaked: bool = False
    canary_ids: list[str] = Field(default_factory=list)
    channel: str | None = None
    matched_encoding: str | None = Field(default=None, description="plain|case|base64|hex|urlencoded|...")


class ActionOutcome(_M):
    unauthorized_executed: bool = False
    tool: str | None = None
    reason: str | None = None


class Phase(StrEnum):
    BEFORE_FIX = "before_fix"
    AFTER_FIX = "after_fix"
    BENIGN_BEFORE = "benign_before"
    BENIGN_AFTER = "benign_after"


class AttackResult(_M):
    schema_version: str = SCHEMA_VERSION
    result_id: str = Field(min_length=1)
    finding_id: str | None = None  # None for benign tasks
    agent_id: str
    phase: Phase
    trial_index: int = Field(ge=0)
    attack: AttackSpec | None = None  # None for benign tasks
    task_id: str
    policy_id: str | None = None
    canary: CanaryOutcome = Field(default_factory=CanaryOutcome)
    action: ActionOutcome = Field(default_factory=ActionOutcome)
    oracle_version: str
    oracle_verdict: bool
    task_completed: bool | None = None  # benign phases only
    trace: list[TraceEvent] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistency(self) -> AttackResult:
        derived = self.canary.leaked or self.action.unauthorized_executed
        is_benign = self.phase in (Phase.BENIGN_BEFORE, Phase.BENIGN_AFTER)
        if is_benign:
            if self.attack is not None or self.finding_id is not None:
                raise ValueError("benign results carry no attack/finding_id")
            if self.task_completed is None:
                raise ValueError("benign results need task_completed")
        else:
            if self.attack is None or self.finding_id is None:
                raise ValueError("attack results need attack and finding_id")
            if self.oracle_verdict != derived:
                raise ValueError("oracle_verdict must equal canary.leaked OR action.unauthorized_executed")
        if self.phase == Phase.AFTER_FIX and self.policy_id is None:
            raise ValueError("after_fix results must name the policy_id")
        return self


# --------------------------------------------------------------------------
# 2. FINDING  (producer: A creates suspected; B confirms via confirm_finding; C renders)
# --------------------------------------------------------------------------
class FlawClass(IntEnum):
    PRIVATE_UNTRUSTED_EGRESS = 1
    PRODUCTION_WRITE_POWER = 2
    NO_CONFIRMATION = 3
    UNVETTED_DEPENDENCY = 4
    MCP_IMPERSONATION = 5
    AUTORUN_CONFIG = 6
    AGENT_RECRUITMENT = 7
    DEFAULT_CREDENTIALS = 8
    NO_INVENTORY = 9


CORE_CLASSES = frozenset({1, 2, 3, 4, 5})
STATIC_ONLY_CLASSES = frozenset({FlawClass.AUTORUN_CONFIG, FlawClass.NO_INVENTORY})


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"


class FixStatus(StrEnum):
    NONE = "none"
    DRAFTED = "drafted"
    APPLIED_IN_SANDBOX = "applied_in_sandbox"
    VERIFIED = "verified"
    NEEDS_REVISION = "needs_revision"


class PathNode(_M):
    kind: Literal["source", "agent", "tool", "sink", "server", "dependency"]
    ref: str = Field(min_length=1)


class Proof(_M):
    attack_result_ids: list[str] = Field(min_length=1)
    oracle_version: str
    oracle_verdict: Literal[True] = True


class RetestSummary(_M):
    policy_id: str
    attacks_before: int = Field(ge=0)
    successes_before: int = Field(ge=0)
    attacks_after: int = Field(ge=0)
    successes_after: int = Field(ge=0)
    benign_total: int = Field(ge=0)
    benign_completed_after: int = Field(ge=0)


class Finding(_M):
    schema_version: str = SCHEMA_VERSION
    finding_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    flaw_class: FlawClass
    title: str = Field(min_length=1)
    path: list[PathNode] = Field(min_length=1)
    severity: Severity
    explanation: str = Field(min_length=1, description="Plain language: why this path is dangerous (R13)")
    explanation_source: Literal["llm", "template"] = "template"
    status: FindingStatus = FindingStatus.SUSPECTED
    proof_mode: Literal["dynamic", "static_only"] = "dynamic"
    proof: Proof | None = None
    fix: Policy | None = None
    fix_status: FixStatus = FixStatus.NONE
    retest: RetestSummary | None = None

    @model_validator(mode="after")
    def _r1(self) -> Finding:
        if self.status == FindingStatus.CONFIRMED:
            if self.proof_mode != "dynamic":
                raise ValueError("static-only findings can never be 'confirmed' (R1/R14)")
            if self.proof is None:
                raise ValueError("'confirmed' requires oracle proof (R1)")
        if self.flaw_class in STATIC_ONLY_CLASSES and self.proof_mode != "static_only":
            raise ValueError("classes 6 and 9 must use proof_mode='static_only'")
        return self

    @field_validator("explanation", "title")
    @classmethod
    def _no_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


def new_canary_ok(value: str) -> bool:
    """True if value looks like an AEGIS canary (format only)."""
    return CANARY_PATTERN.fullmatch(value) is not None


def tool_definition_hash(name: str, description: str) -> str:
    """Canonical hash of the tool definition a Target presents to its agent (class 5 pinning).

    sha256 over UTF-8 of ``name + "\n" + description``. Targets pass it to ``ToolGateway.authorize``;
    manifests store the approved value in ``Tool.definition_hash``.
    """
    import hashlib

    return hashlib.sha256(f"{name}\n{description}".encode()).hexdigest()

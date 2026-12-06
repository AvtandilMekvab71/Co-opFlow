"""Shared strict wire contracts. Money is serialized as exact decimal strings."""
from datetime import datetime, timezone
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import (AliasChoices, AwareDatetime, BaseModel, ConfigDict, Field,
                      SecretStr, StringConstraints, computed_field, model_validator)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


Text = Annotated[str, StringConstraints(strict=True, strip_whitespace=True, min_length=1, max_length=256)]
Money = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]
PositiveMoney = Annotated[Decimal, Field(gt=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
AGENTIC_PAYMENT_PROTOCOL = 'coopflow.ap2-acp-inspired.v1'
class ActionType(StrEnum):
    PAY = 'PAY'
    REFUND = 'REFUND'
    OPEN_DISPUTE = 'OPEN_DISPUTE'
    VIEW = 'VIEW'
    FX_LOOKUP = 'FX_LOOKUP'

    @classmethod
    def _missing_(cls, value):
        return cls.__members__.get({'DISPUTE': 'OPEN_DISPUTE'}.get(str(value).upper(), str(value).upper()))


class DecisionType(StrEnum):
    ALLOW = 'ALLOW'
    REQUIRE_APPROVAL = 'REQUIRE_APPROVAL'
    ASK = 'ASK'
    BLOCK = 'BLOCK'


class TransactionState(StrEnum):
    PENDING = 'PENDING'
    AWAITING_APPROVAL = 'AWAITING_APPROVAL'
    SUCCEEDED = 'SUCCEEDED'
    FAILED = 'FAILED'
    BLOCKED = 'BLOCKED'
    REFUNDED = 'REFUNDED'

    @classmethod
    def _missing_(cls, value):
        return cls.__members__.get({'intent': 'PENDING', 'authorized': 'PENDING', 'captured': 'PENDING',
            'settled': 'SUCCEEDED', 'disputed': 'SUCCEEDED', 'pending_approval': 'AWAITING_APPROVAL',
            'blocked': 'BLOCKED', 'refunded': 'REFUNDED'}.get(value))


class TaskState(StrEnum):
    SUBMITTED = 'SUBMITTED'
    DISCLOSED = 'DISCLOSED'
    SCANNING = 'SCANNING'
    EVALUATING = 'EVALUATING'
    AWAITING_CLARIFICATION = 'AWAITING_CLARIFICATION'
    AWAITING_APPROVAL = 'AWAITING_APPROVAL'
    BLOCKED = 'BLOCKED'
    EXECUTING = 'EXECUTING'
    SUCCEEDED = 'SUCCEEDED'
    FAILED = 'FAILED'
    EXPIRED = 'EXPIRED'
    AUDITED = 'AUDITED'


class IssueType(StrEnum):
    APPROVAL_PENDING = 'APPROVAL_PENDING'
    CLARIFICATION_NEEDED = 'CLARIFICATION_NEEDED'
    SECURITY_ALERT = 'SECURITY_ALERT'
    POLICY_VIOLATION = 'POLICY_VIOLATION'
    SYSTEM_FAULT = 'SYSTEM_FAULT'
    DUPLICATE = 'DUPLICATE'
    REFUND_REVIEW = 'REFUND_REVIEW'


class Contract(BaseModel):
    model_config = ConfigDict(extra='forbid', validate_assignment=True)


class AgentIdentity(Contract):
    agent_id: Text
    operator: Text
    principal: Text
    public_key: Text
    created_at: AwareDatetime
    active: bool = Field(default=True, strict=True)


class MandateTerms(Contract):
    mandate_id: Text
    principal: Text
    agent_id: Text
    allowed_categories: list[Text] = Field(min_length=1)
    blocked_categories: list[Text]
    max_per_txn: PositiveMoney
    max_per_session: PositiveMoney
    max_per_period: PositiveMoney
    merchant_allowlist: list[Text]
    approval_threshold: Money
    expires_at: AwareDatetime


class Mandate(MandateTerms):
    """Sandbox delegated authority; Ed25519 verification remains local and deterministic."""
    signature: Text


class SelfDisclosure(Contract):
    agent_id: Text
    acting_for: Text = Field(validation_alias=AliasChoices('acting_for', 'principal'))
    mandate_id: Text | None = None
    scope_summary: Text = 'Mandate-scoped sandbox action'
    intent: ActionType
    ts: AwareDatetime = Field(default_factory=utcnow)
    declared_scope: list[Text] | None = Field(default=None, min_length=1)
    declared_limit: PositiveMoney | None = None

    @property
    def principal(self):
        return self.acting_for


class ProposedAction(Contract):
    action_id: Text
    task_id: Text | None = None
    parent_action_id: Text | None = None
    mandate_id: Text | None = None
    action_type: ActionType = Field(validation_alias=AliasChoices('action_type', 'type'))
    merchant: Text | None = None
    category: Text | None = None
    recipient: Text | None = None
    recipient_candidates: list[Text] = Field(default_factory=list)
    confidence_score: float = Field(default=1.0, ge=0, le=1, allow_inf_nan=False, strict=True)
    missing_slots: list[Text] = Field(default_factory=list)
    amount: PositiveMoney | None = None
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')] = 'GEL'
    source_context_hash: Digest | None = None
    risk_flags: list[Text] = Field(default_factory=list)
    disclosure: SelfDisclosure | None
    idempotency_key: Text
    original_txn_id: Text | None = None
    payment_token: SecretStr | None = Field(default=None, exclude=True, repr=False,
        description='Ephemeral opaque sandbox credential reference; never authorizes payment and is never serialized.')
    ts: AwareDatetime = Field(default_factory=utcnow)

    @model_validator(mode='after')
    def bind_mandate(self):
        if self.mandate_id is None and self.disclosure is not None:
            object.__setattr__(self, 'mandate_id', self.disclosure.mandate_id)
        return self

    @property
    def type(self):
        return self.action_type


class ClarificationPrompt(Contract):
    question_ka: Text
    question_en: Text
    options: list[Text] = Field(default_factory=list)


class PolicyDecision(Contract):
    decision: DecisionType
    primary_rule_id: str = '17'
    reasons: list[str]
    rule_ids: list[str] = Field(min_length=1)
    tier: Literal[0, 1, 2] = 2
    approval_ttl_seconds: int | None = Field(default=None, gt=0)
    clarification: ClarificationPrompt | None = None
    policy_pack_id: str = 'legacy'
    policy_pack_version: str = 'legacy'
    original_transaction_ref: str | None = None


class TransactionRecord(Contract):
    txn_id: Text
    task_id: Text | None = None
    action_id: Text
    mandate_id: Text | None = None
    idempotency_key: Text
    state: TransactionState
    action_type: ActionType = ActionType.PAY
    amount: PositiveMoney | None = None
    currency: str
    merchant: str | None = None
    category: str | None = None
    original_txn_id: Text | None = None
    evidence: dict
    history: list[dict]
    created_at: AwareDatetime
    updated_at: AwareDatetime


class AuditEvent(Contract):
    seq: int | None = None
    event_id: str
    task_id: str | None = None
    stage: str = 'system'
    rule_ids: list[str] = Field(default_factory=list)
    timestamp: AwareDatetime = Field(validation_alias=AliasChoices('timestamp', 'ts'))
    actor: Literal['agent', 'human', 'system']
    event_type: str
    payload: dict
    payload_hash: Digest
    prev_hash: str
    hash: Digest

    @computed_field
    @property
    def ts(self) -> AwareDatetime:
        return self.timestamp

    @model_validator(mode='before')
    @classmethod
    def read_timestamp_alias(cls, value):
        if isinstance(value, dict) and 'timestamp' in value and 'ts' in value:
            value = {k: v for k, v in value.items() if k != 'ts'}
        return value


class TenantPolicy(Contract):
    tenant_id: Text
    policy_pack_id: Text
    policy_pack_version: Text
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')]
    approval_max: PositiveMoney = Field(validation_alias=AliasChoices('approval_max', 'default_max_per_txn'))
    auto_allow_below: Money = Field(validation_alias=AliasChoices('auto_allow_below', 'default_approval_threshold'))
    approval_ttl_seconds: int = Field(gt=0, strict=True)
    velocity_window_seconds: int = Field(gt=0, strict=True)
    velocity_max_count: int = Field(gt=0, strict=True)
    clarification_confidence_threshold: float = Field(ge=0, le=1, allow_inf_nan=False)
    allowed_categories: list[Text] = Field(min_length=1)
    blocked_categories: list[Text]
    merchant_allowlist: list[Text]
    require_approval_for_unknown_merchant: bool = Field(strict=True)
    refund_window_hours: int = Field(gt=0, strict=True)

    @model_validator(mode='after')
    def valid_thresholds(self):
        if self.auto_allow_below > self.approval_max:
            raise ValueError('INVALID_POLICY_THRESHOLDS')
        return self

    @property
    def default_max_per_txn(self):
        return self.approval_max

    @property
    def default_approval_threshold(self):
        return self.auto_allow_below


class Approval(Contract):
    action_id: Text
    action_hash: Digest
    approved: bool = Field(strict=True)
    expires_at: AwareDatetime
    nonce: Text
    signature: Text


class LifecycleRequest(Contract):
    reason: Text
    evidence: dict = Field(default_factory=dict)


class ExecutionResult(Contract):
    decision: PolicyDecision
    transaction: TransactionRecord


class ErrorResponse(Contract):
    decision: Literal['BLOCK'] = 'BLOCK'
    detail: str
    primary_rule_id: str = '17'
    rule_ids: list[str] = Field(default_factory=lambda: ['17'])
    tier: Literal[2] = 2


class MerchantListing(Contract):
    merchant: Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9._-]{0,127}$')]
    category: Annotated[str, StringConstraints(pattern=r'^[a-z][a-z0-9_]{0,63}$')]
    price: PositiveMoney
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')]
    title: str = Field(default='', max_length=16000)
    description: str = Field(default='', max_length=16000)
    metadata: dict = Field(default_factory=dict)


class ScanResult(Contract):
    excerpts_hash: Digest = Field(validation_alias=AliasChoices('excerpts_hash', 'source_context_hash'))
    flags: list[str] = Field(default_factory=list, validation_alias=AliasChoices('flags', 'risk_flags'))
    attempted_param_changes: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)

    @property
    def source_context_hash(self):
        return self.excerpts_hash

    @property
    def risk_flags(self):
        return self.flags


class Task(Contract):
    task_id: Text
    tenant_id: Text
    mandate_id: Text | None = None
    text: str
    state: TaskState
    created_at: AwareDatetime = Field(default_factory=utcnow)
    updated_at: AwareDatetime = Field(default_factory=utcnow)


class Issue(Contract):
    issue_id: Text
    task_id: Text
    type: IssueType
    severity: Literal['INFO', 'WARN', 'CRITICAL']
    status: Literal['OPEN', 'ACKED', 'RESOLVED'] = 'OPEN'
    assigned_to: Text | None = None
    resolution_note: str | None = None


class OutputGuardResult(Contract):
    decision: DecisionType
    rule_ids: list[str]
    issue_type: IssueType | None = None
    safe_text: str | None = None


class AgentRunRequest(Contract):
    user_goal: str = Field(min_length=1, max_length=16000)
    mandate: Mandate
    merchant_listing: dict
    action_id: Text
    idempotency_key: Text
    mode: Literal['mock', 'live'] | None = None
    agent_response: str | None = Field(default=None, max_length=16000)


class ExecutionBundle(Contract):
    disclosure: SelfDisclosure
    scan_result: ScanResult
    proposal: ProposedAction
    mode: Literal['mock', 'live']
    decision: PolicyDecision
    transaction: TransactionRecord | None = None
    audit_events: list[AuditEvent]
    task_id: str | None = None
    response: str | None = None
    output_guard: OutputGuardResult | None = None


class TenantSelection(Contract):
    tenant_id: Text


class TenantListing(Contract):
    active_tenant_id: str
    tenants: list[TenantPolicy]


class DemoResult(Contract):
    scenario_name: str
    tenant_id: str
    runs: list[ExecutionBundle]
    final_transaction: TransactionRecord | None = None
    audit_events: list[AuditEvent]
    tenant_audits: dict[str, list[AuditEvent]]
    audit_valid: bool
    audit_error: str | None = None
    comparison: dict[str, PolicyDecision] = Field(default_factory=dict)
    tasks: list['TrackedTask'] = Field(default_factory=list)


class DemoReset(Contract):
    session_id: str
    preserved_history: bool = True


class TaskCreate(Contract):
    tenant_id: Text
    mandate_id: Text | None = None
    text: str = Field(min_length=1, max_length=16000)
    scenario_id: Text | None = None
    proposal: ProposedAction | None = None
    mode: Literal['mock', 'live'] | None = None
    agent_id: Text | None = None


class ApprovalChallenge(Contract):
    action_id: str
    action_hash: Digest
    expires_at: AwareDatetime
    nonce: str


class TaskApproval(Contract):
    approve: bool = Field(strict=True)
    signature: Text


class TaskClarification(Contract):
    answer: str = Field(min_length=1, max_length=16000)


class IssuePatch(Contract):
    status: Literal['OPEN', 'ACKED', 'RESOLVED'] | None = None
    assigned_to: Text | None = None
    resolution_note: str | None = Field(default=None, max_length=16000)


class TrackedIssue(Issue):
    tenant_id: str
    action_id: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    resolution_note_hash: Digest | None = None
    created_at: AwareDatetime = Field(default_factory=utcnow)
    updated_at: AwareDatetime = Field(default_factory=utcnow)


class TrackedTask(Task):
    text_hash: Digest
    scenario_id: str | None = None
    action_id: str | None = None
    outcome: TaskState | None = None
    decision: PolicyDecision | None = None
    transaction: TransactionRecord | None = None
    approval_challenge: ApprovalChallenge | None = None
    response: str | None = None
    output_guard: OutputGuardResult | None = None
    issues: list[TrackedIssue] = Field(default_factory=list)


class StageEvent(Contract):
    id: int
    task_id: str
    state: TaskState
    stage: str
    timestamp: AwareDatetime
    rule_ids: list[str]
    audit_event_id: str


class TraceCard(Contract):
    stage: str
    timestamp: AwareDatetime
    rule_ids: list[str]
    audit_event_ids: list[str]
    audit_url: str


class TaskReplay(Contract):
    task_id: str
    policy_pack_id: str
    dry_run: Literal[True] = True
    decision: PolicyDecision

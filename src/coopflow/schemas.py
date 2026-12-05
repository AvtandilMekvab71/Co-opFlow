"""Shared v1 wire contracts. Money is serialized as exact decimal strings."""
from datetime import datetime, timezone
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


Text = Annotated[str, StringConstraints(strict=True, strip_whitespace=True, min_length=1, max_length=256)]
Money = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]
PositiveMoney = Annotated[Decimal, Field(gt=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
State = Literal['intent', 'authorized', 'captured', 'settled', 'refunded', 'disputed', 'blocked', 'pending_approval']


class Contract(BaseModel):
    model_config = ConfigDict(extra='forbid', validate_assignment=True)


class AgentIdentity(Contract):
    agent_id: Text
    operator: Text
    principal: Text
    public_key: Text
    created_at: AwareDatetime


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
    signature: Text


class SelfDisclosure(Contract):
    agent_id: Text
    principal: Text
    mandate_id: Text
    intent: Literal['pay', 'refund', 'dispute']
    declared_scope: list[Text] = Field(min_length=1)
    declared_limit: PositiveMoney


class ProposedAction(Contract):
    action_id: Text
    mandate_id: Text
    type: Literal['pay', 'refund', 'dispute']
    merchant: Text
    category: Text
    amount: PositiveMoney
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')] = 'GEL'
    source_context_hash: Digest
    risk_flags: list[Text]
    disclosure: SelfDisclosure | None
    idempotency_key: Text


class PolicyDecision(Contract):
    decision: Literal['ALLOW', 'REQUIRE_APPROVAL', 'BLOCK']
    reasons: list[str]
    rule_ids: list[str]
    policy_pack_version: str


class TransactionRecord(Contract):
    txn_id: Text
    action_id: Text
    mandate_id: Text
    idempotency_key: Text
    state: State
    amount: PositiveMoney
    currency: str
    merchant: str
    category: str
    evidence: dict
    history: list[dict]
    created_at: AwareDatetime
    updated_at: AwareDatetime


class AuditEvent(Contract):
    event_id: str
    timestamp: AwareDatetime
    actor: Literal['agent', 'human', 'system']
    event_type: str
    payload: dict
    payload_hash: Digest
    prev_hash: str
    hash: Digest


class TenantPolicy(Contract):
    tenant_id: Text
    policy_pack_version: Text
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')]
    default_max_per_txn: PositiveMoney
    default_approval_threshold: Money
    allowed_categories: list[Text] = Field(min_length=1)
    blocked_categories: list[Text]
    merchant_allowlist: list[Text]
    require_approval_for_unknown_merchant: bool = Field(strict=True)
    block_on_injection_flag: bool = Field(strict=True)
    refund_window_hours: int = Field(gt=0, strict=True)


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


class MerchantListing(Contract):
    merchant: Annotated[str, StringConstraints(pattern=r'^[a-z0-9][a-z0-9._-]{0,127}$')]
    category: Annotated[str, StringConstraints(pattern=r'^[a-z][a-z0-9_]{0,63}$')]
    price: PositiveMoney
    currency: Annotated[str, StringConstraints(pattern=r'^[A-Z]{3}$')]
    title: str = Field(default='', max_length=16000)
    description: str = Field(default='', max_length=16000)
    metadata: dict = Field(default_factory=dict)


class ScanResult(Contract):
    source_context_hash: Digest
    risk_flags: list[str]
    matched_rules: list[str]


class AgentRunRequest(Contract):
    user_goal: str = Field(min_length=1, max_length=16000)
    mandate: Mandate
    merchant_listing: dict
    action_id: Text
    idempotency_key: Text
    mode: Literal['mock', 'live'] | None = None


class ExecutionBundle(Contract):
    disclosure: SelfDisclosure
    scan_result: ScanResult
    proposal: ProposedAction
    mode: Literal['mock', 'live']
    decision: PolicyDecision
    transaction: TransactionRecord
    audit_events: list[AuditEvent]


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


class DemoReset(Contract):
    session_id: str
    preserved_history: bool = True

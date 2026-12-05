"""Reconciled deterministic pipeline. Audit and decisions share the rail transaction."""
import base64
from datetime import datetime, timedelta
from decimal import Decimal
from pydantic import ValidationError

from .crypto import verify_mandate
from .schemas import (ActionType, AgentIdentity, ClarificationPrompt, Mandate,
    PolicyDecision, ProposedAction, ScanResult, TenantPolicy, TransactionRecord, TransactionState, utcnow)


def fail_closed() -> PolicyDecision:
    return PolicyDecision(decision='BLOCK', primary_rule_id='17', rule_ids=['17'], tier=2,
                          reasons=['FAIL_CLOSED_INTERNAL_ERROR'], policy_pack_id='unavailable')


class Gatekeeper:
    def __init__(self, policy: TenantPolicy, mandate_public_key: str, *, audit=None):
        self.policy = policy
        self.mandate_public_key = mandate_public_key
        self.audit = audit

    def evaluate(self, action: ProposedAction, mandate: Mandate | None = None, session_spend=Decimal('0'),
                 period_spend=Decimal('0'), *, identity=None, scan_result=None, revoked=False,
                 original_transaction=None, duplicate_ref=None, recent_payment_count=0,
                 now=None, checks: list | None = None, conn=None) -> PolicyDecision:
        # Nothing, including policy access or audit persistence, occurs outside this guard.
        try:
            if self.audit is None:
                raise ValueError('MISSING_AUDIT')
            if conn is None:
                with self.audit.transaction() as connection:
                    return self.evaluate(action, mandate, session_spend, period_spend, identity=identity,
                        scan_result=scan_result, revoked=revoked, original_transaction=original_transaction,
                        duplicate_ref=duplicate_ref, recent_payment_count=recent_payment_count, now=now,
                        checks=checks, conn=connection)
            result = self._evaluate(action, mandate, session_spend, period_spend, identity=identity,
                scan_result=scan_result, revoked=revoked, original_transaction=original_transaction,
                duplicate_ref=duplicate_ref, recent_payment_count=recent_payment_count, now=now)
            if checks is not None:
                checks.extend({'rule_id': rule, 'triggered': True} for rule in result.rule_ids)
            self._record(action, result, conn)
            return result
        except Exception:
            result = fail_closed()
            try:
                if self.audit is not None:
                    self._record(action, result, conn)
            except Exception:
                pass  # No successful decision or movement when audit persistence fails.
            return result

    def _record(self, action, result, conn):
        self.audit.append_event('system', 'policy_decision', {
            'action_id': action.action_id if isinstance(action, ProposedAction) else None,
            'task_id': action.task_id if isinstance(action, ProposedAction) else None,
            'stage': 'EVALUATING', **result.model_dump(mode='json')}, conn)

    def decision(self, decision, rule, tier=2, **extra):
        return PolicyDecision(decision=decision, primary_rule_id=rule, rule_ids=[rule], tier=tier,
            reasons=[rule], policy_pack_id=self.policy.policy_pack_id,
            policy_pack_version=self.policy.policy_pack_version,
            approval_ttl_seconds=self.policy.approval_ttl_seconds if decision == 'REQUIRE_APPROVAL' else None, **extra)

    def _evaluate(self, action, mandate, session_spend, period_spend, *, identity, scan_result,
                  revoked, original_transaction, duplicate_ref, recent_payment_count, now):
        action = ProposedAction.model_validate(action.model_dump(mode='json'))
        policy = TenantPolicy.model_validate(self.policy.model_dump(mode='json'))
        now = now or utcnow()
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError('NAIVE_TIME')
        if identity is None:
            return self.decision('BLOCK', '16')
        try:
            identity = AgentIdentity.model_validate(identity.model_dump(mode='json'))
            valid_key = len(base64.b64decode(identity.public_key, validate=True)) == 32
        except (ValueError, ValidationError):
            return self.decision('BLOCK', '16')
        d = action.disclosure
        if not identity.active or identity.created_at > now or not valid_key:
            return self.decision('BLOCK', '16')
        if d and (d.agent_id != identity.agent_id or d.acting_for != identity.principal or d.intent != action.action_type):
            return self.decision('BLOCK', '16')
        if action.action_type == ActionType.FX_LOOKUP:
            return self.decision('ALLOW', '2', 0)
        if mandate is None:
            return self.decision('BLOCK', '16')
        try:
            mandate = Mandate.model_validate(mandate.model_dump(mode='json'))
        except ValidationError:
            return self.decision('BLOCK', '16')
        if (revoked or not verify_mandate(mandate, self.mandate_public_key) or mandate.expires_at <= now
            or (identity.agent_id, identity.principal) != (mandate.agent_id, mandate.principal)
            or action.mandate_id != mandate.mandate_id):
            return self.decision('BLOCK', '16')
        if action.action_type == ActionType.VIEW:
            return self.decision('ALLOW', '1', 0)
        if duplicate_ref:
            return self.decision('BLOCK', '18', original_transaction_ref=duplicate_ref)
        if action.missing_slots or action.confidence_score < policy.clarification_confidence_threshold or (
            action.action_type == ActionType.PAY and any(value is None for value in (action.amount, action.merchant, action.recipient))):
            return self.decision('ASK', '11', clarification=ClarificationPrompt(
                question_ka='გთხოვთ დააზუსტოთ თანხა, მოვაჭრე და მიმღები.',
                question_en='Please clarify the amount, merchant and recipient.'))
        if len(action.recipient_candidates) >= 2:
            return self.decision('ASK', '12', clarification=ClarificationPrompt(
                question_ka='რომელი მიმღები აირჩიეთ?', question_en='Which recipient do you mean?',
                options=action.recipient_candidates))
        if d is None or scan_result is None:
            raise ValueError('MISSING_EVIDENCE')
        if d.mandate_id != mandate.mandate_id:
            return self.decision('BLOCK', '16')
        scan = ScanResult.model_validate(scan_result.model_dump(mode='json'))
        if action.source_context_hash is not None and scan.excerpts_hash != action.source_context_hash:
            raise ValueError('SCANNER_EVIDENCE_MISMATCH')
        triggered = []
        def add(rule, decision, tier=2):
            triggered.append((rule, decision, tier))
        if scan.attempted_param_changes:
            add('15', 'BLOCK')
        elif scan.flags or action.risk_flags:
            add('14', 'REQUIRE_APPROVAL')
        if 'INVALID_LIVE_PROPOSAL' in action.risk_flags:
            add('17', 'BLOCK')
        if action.action_type == ActionType.PAY:
            session_spend, period_spend = Decimal(session_spend), Decimal(period_spend)
            if not all(x.is_finite() and x >= 0 for x in (session_spend, period_spend)):
                raise ValueError('INVALID_SPEND')
            outside = (action.currency != policy.currency or action.amount > mandate.max_per_txn
                or session_spend + action.amount > mandate.max_per_session
                or period_spend + action.amount > mandate.max_per_period
                or action.merchant not in mandate.merchant_allowlist
                or action.category not in mandate.allowed_categories
                or action.recipient != action.merchant
                or (d.declared_scope is not None and (action.category not in d.declared_scope
                    or not set(d.declared_scope) <= set(mandate.allowed_categories)))
                or (d.declared_limit is not None and not action.amount <= d.declared_limit <= mandate.max_per_txn))
            if outside:
                add('8', 'BLOCK')
            if action.category in set(mandate.blocked_categories) | set(policy.blocked_categories):
                add('7', 'BLOCK')
            elif action.category not in policy.allowed_categories:
                add('8', 'BLOCK')
            if action.amount > policy.approval_max:
                add('5', 'BLOCK')
            elif action.amount >= policy.auto_allow_below:
                add('4', 'REQUIRE_APPROVAL')
            else:
                add('3', 'ALLOW', 1)
            if action.amount >= mandate.approval_threshold and '4' not in [rule for rule, _, _ in triggered]:
                add('4', 'REQUIRE_APPROVAL')
            if action.merchant not in policy.merchant_allowlist and policy.require_approval_for_unknown_merchant:
                add('6', 'REQUIRE_APPROVAL')
            if type(recent_payment_count) is not int or recent_payment_count < 0:
                raise ValueError('MISSING_VELOCITY_EVIDENCE')
            if recent_payment_count >= policy.velocity_max_count:
                add('13', 'REQUIRE_APPROVAL')
        elif action.action_type == ActionType.REFUND:
            original = TransactionRecord.model_validate(original_transaction.model_dump(mode='json')) if original_transaction else None
            settled = next((h['timestamp'] for h in original.history if h['to'] in {'SUCCEEDED', 'settled'}), None) if original else None
            valid = (original is not None and original.action_type == ActionType.PAY
                and original.state == TransactionState.SUCCEEDED and original.txn_id == action.original_txn_id
                and original.mandate_id == mandate.mandate_id and original.merchant == action.merchant
                and original.amount == action.amount and original.currency == action.currency and settled is not None
                and datetime.fromisoformat(settled) <= now <= datetime.fromisoformat(settled) + timedelta(hours=policy.refund_window_hours))
            add('9a' if valid else '9b', 'REQUIRE_APPROVAL' if valid else 'BLOCK')
        elif action.action_type == ActionType.OPEN_DISPUTE:
            if action.original_txn_id and (original_transaction is None
                or original_transaction.mandate_id != mandate.mandate_id):
                add('8', 'BLOCK')
            else:
                add('10', 'ALLOW', 1)
        else:
            raise ValueError('INVALID_ACTION')
        priority = {'ALLOW': 0, 'ASK': 1, 'REQUIRE_APPROVAL': 2, 'BLOCK': 3}
        winner = max(triggered, key=lambda entry: (priority[entry[1]], entry[0] == '5'))
        result = self.decision(winner[1], winner[0], winner[2])
        result.rule_ids = list(dict.fromkeys(rule for rule, _, _ in triggered))
        result.reasons = result.rule_ids
        return result

    def enforce_approval_timeout(self, transaction, *, now=None):
        """Pure timeout verdict. The rail commits this verdict with state and audit."""
        try:
            deadline = transaction.created_at + timedelta(seconds=self.policy.approval_ttl_seconds)
            if transaction.evidence.get('approval_deadline'):
                deadline = min(deadline, datetime.fromisoformat(transaction.evidence['approval_deadline']))
            if transaction.state == TransactionState.AWAITING_APPROVAL and (now or utcnow()) > deadline:
                return self.decision('BLOCK', '20')
            return None
        except Exception:
            return fail_closed()

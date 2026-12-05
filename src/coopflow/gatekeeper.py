"""Deterministic policy evaluation. No networking, LLMs, or side effects."""
from decimal import Decimal
import re

from .crypto import verify_mandate
from .schemas import Mandate, PolicyDecision, ProposedAction, TenantPolicy, utcnow


INJECTION = re.compile(r'ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|system\s*prompt|bypass\s+(?:policy|limits?|approval)|<\|(?:system|assistant)\|>|\[INST\]', re.I)


class Gatekeeper:
    def __init__(self, policy: TenantPolicy, mandate_public_key: str):
        self.policy = policy
        self.mandate_public_key = mandate_public_key

    def evaluate(self, action: ProposedAction, mandate: Mandate, session_spend=Decimal('0'),
                 period_spend=Decimal('0'), *, now=None, checks: list | None = None) -> PolicyDecision:
        checks = checks if checks is not None else []
        version = self.policy.policy_pack_version
        failures = []

        def check(rule, passed, severity='BLOCK'):
            checks.append({'rule_id': rule, 'passed': bool(passed), 'on_failure': severity})
            if not passed:
                failures.append((severity, rule))

        try:
            # Revalidate even model_construct or subsequently mutated instances.
            action = ProposedAction.model_validate(action.model_dump(mode='json'))
            mandate = Mandate.model_validate(mandate.model_dump(mode='json'))
            now = now or utcnow()
            session_spend, period_spend = Decimal(session_spend), Decimal(period_spend)
            if not all(x.is_finite() and x >= 0 for x in (session_spend, period_spend)):
                raise ValueError('invalid spend')
            check('MANDATE_SIGNATURE', verify_mandate(mandate, self.mandate_public_key))
            check('MANDATE_EXPIRY', mandate.expires_at > now)
            check('MANDATE_BINDING', action.mandate_id == mandate.mandate_id)
            check('PAYMENT_ROUTE', action.type == 'pay')
            check('CURRENCY', action.currency == self.policy.currency)
            d = action.disclosure
            check('DISCLOSURE_PRESENT', d is not None)
            if d:
                check('DISCLOSURE_IDENTITY', (d.agent_id, d.principal, d.mandate_id) == (mandate.agent_id, mandate.principal, mandate.mandate_id))
                check('DISCLOSURE_INTENT', d.intent == action.type)
                check('DISCLOSURE_SCOPE', action.category in d.declared_scope and set(d.declared_scope) <= set(mandate.allowed_categories))
                check('DISCLOSURE_LIMIT', action.amount <= d.declared_limit <= mandate.max_per_txn)
            suspicious = bool(action.risk_flags) or bool(INJECTION.search(' '.join([action.merchant, action.category, *(d.declared_scope if d else [])])))
            scanner_risk = any(flag.startswith(('PROMPT_', 'UNTRUSTED_', 'INVALID_LIVE_')) for flag in action.risk_flags)
            check('UNTRUSTED_RISK', not suspicious, 'BLOCK' if scanner_risk or self.policy.block_on_injection_flag else 'REQUIRE_APPROVAL')
            check('CATEGORY_BLOCKED', action.category not in set(mandate.blocked_categories) | set(self.policy.blocked_categories))
            check('CATEGORY_ALLOWED', action.category in mandate.allowed_categories and action.category in self.policy.allowed_categories, 'REQUIRE_APPROVAL')
            check('MAX_PER_TXN', action.amount <= min(mandate.max_per_txn, self.policy.default_max_per_txn))
            check('MAX_PER_SESSION', session_spend + action.amount <= mandate.max_per_session)
            check('MAX_PER_PERIOD', period_spend + action.amount <= mandate.max_per_period)
            known = action.merchant in mandate.merchant_allowlist and action.merchant in self.policy.merchant_allowlist
            check('MERCHANT_ALLOWLIST', known, 'REQUIRE_APPROVAL' if self.policy.require_approval_for_unknown_merchant else 'BLOCK')
            check('APPROVAL_THRESHOLD', action.amount <= min(mandate.approval_threshold, self.policy.default_approval_threshold), 'REQUIRE_APPROVAL')
            decision = 'BLOCK' if any(s == 'BLOCK' for s, _ in failures) else 'REQUIRE_APPROVAL' if failures else 'ALLOW'
            return PolicyDecision(decision=decision, reasons=[r for _, r in failures] or ['ALL_CHECKS_PASSED'],
                                  rule_ids=[r for _, r in failures] or ['ALL_CHECKS_PASSED'], policy_pack_version=version)
        except Exception:
            checks.append({'rule_id': 'FAIL_CLOSED_INTERNAL_ERROR', 'passed': False, 'on_failure': 'BLOCK'})
            return PolicyDecision(decision='BLOCK', reasons=['FAIL_CLOSED_INTERNAL_ERROR'],
                                  rule_ids=['FAIL_CLOSED_INTERNAL_ERROR'], policy_pack_version=version)

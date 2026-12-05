"""Local payment simulator. Spend reservations, state, and audit commit together."""
from datetime import datetime, timedelta
from decimal import Decimal
import json
from uuid import uuid4

from .audit_log import AuditLog
from .crypto import canonical_json, digest, sign_mandate, verify_approval
from .gatekeeper import Gatekeeper
from .schemas import (Approval, ExecutionResult, LifecycleRequest, Mandate, MandateTerms,
                      PolicyDecision, ProposedAction, TransactionRecord, utcnow)


class Conflict(ValueError):
    pass


class NotFound(ValueError):
    pass


class InvalidApproval(ValueError):
    pass


class SandboxRail:
    transitions = {
        'intent': {'authorized', 'pending_approval', 'blocked'},
        'pending_approval': {'authorized', 'blocked'},
        'authorized': {'captured'}, 'captured': {'settled'},
        'settled': {'disputed', 'refunded'}, 'disputed': {'refunded'},
    }

    def __init__(self, audit: AuditLog, gatekeeper: Gatekeeper, signing_key: str, approval_public_key: str | None):
        self.audit, self.gatekeeper = audit, gatekeeper
        self.signing_key, self.approval_public_key = signing_key, approval_public_key

    def create_mandate(self, terms: MandateTerms) -> Mandate:
        if terms.expires_at <= utcnow():
            raise Conflict('MANDATE_ALREADY_EXPIRED')
        mandate = sign_mandate(terms, self.signing_key)
        with self.audit.transaction() as conn:
            if conn.execute('SELECT 1 FROM mandates WHERE mandate_id=?', (mandate.mandate_id,)).fetchone():
                raise Conflict('MANDATE_ID_EXISTS')
            conn.execute('INSERT INTO mandates VALUES(?,?)', (mandate.mandate_id, mandate.model_dump_json()))
            self.audit.append_event('system', 'mandate_created', {'mandate_id': mandate.mandate_id, 'terms_hash': digest(terms.model_dump(mode='json'))}, conn)
        return mandate

    def _mandate(self, mandate_id, conn):
        row = conn.execute('SELECT record FROM mandates WHERE mandate_id=?', (mandate_id,)).fetchone()
        return Mandate.model_validate_json(row['record']) if row else None

    def _spend(self, mandate_id, conn, exclude_txn=None):
        session = period = Decimal('0')
        today = utcnow().date()
        for row in conn.execute('SELECT record FROM transactions'):
            tx = TransactionRecord.model_validate_json(row['record'])
            if tx.mandate_id != mandate_id or tx.txn_id == exclude_txn or tx.state in {'blocked', 'refunded'}:
                continue
            session += tx.amount
            settled = next((x for x in tx.history if x['to'] == 'settled'), None)
            charged_at = datetime.fromisoformat(settled['timestamp']) if settled else tx.created_at
            if charged_at.date() == today:
                period += tx.amount
        return session, period

    def _evaluate(self, action, conn, exclude_txn=None):
        mandate = self._mandate(action.mandate_id, conn)
        checks = []
        if mandate is None:
            decision = PolicyDecision(decision='BLOCK', reasons=['MANDATE_NOT_FOUND'], rule_ids=['MANDATE_NOT_FOUND'], policy_pack_version=self.gatekeeper.policy.policy_pack_version)
            checks.append({'rule_id': 'MANDATE_NOT_FOUND', 'passed': False})
        else:
            decision = self.gatekeeper.evaluate(action, mandate, *self._spend(action.mandate_id, conn, exclude_txn), checks=checks)
        for check in checks:
            self.audit.append_event('system', 'policy_check', {'action_id': action.action_id, **check}, conn)
        self.audit.append_event('system', 'policy_decision', {'action_id': action.action_id, **decision.model_dump(mode='json')}, conn)
        return decision

    def evaluate(self, action: ProposedAction) -> PolicyDecision:
        with self.audit.transaction() as conn:
            return self._evaluate(action, conn)

    def _transition(self, tx, state, conn, actor='system'):
        if state not in self.transitions.get(tx.state, set()):
            raise Conflict('INVALID_STATE_TRANSITION')
        previous = tx.state
        tx.state, tx.updated_at = state, utcnow()
        tx.history.append({'from': previous, 'to': state, 'timestamp': tx.updated_at.isoformat()})
        if state == 'settled':
            tx.evidence['sandbox_receipt'] = {'reference': 'TBC-SBX-' + uuid4().hex, 'status': 'SIMULATED', 'settled_at': tx.updated_at.isoformat()}
        self.audit.append_event(actor, 'state_transition', {'txn_id': tx.txn_id, 'action_id': tx.action_id, 'from': previous, 'to': state}, conn)

    def _settle(self, tx, conn):
        for state in ('authorized', 'captured', 'settled'):
            self._transition(tx, state, conn)

    def _save(self, tx, decision, conn):
        conn.execute('UPDATE transactions SET record=?,decision=? WHERE txn_id=?', (tx.model_dump_json(), decision.model_dump_json(), tx.txn_id))

    def execute(self, action: ProposedAction, *, expected_mandate: Mandate | None = None) -> ExecutionResult:
        with self.audit.transaction() as conn:
            if expected_mandate is not None:
                stored = self._mandate(action.mandate_id, conn)
                if stored is None or stored != expected_mandate:
                    raise InvalidApproval('MANDATE_MISMATCH')
            action_hash = digest(action.model_dump(mode='json'))
            existing = conn.execute('SELECT * FROM transactions WHERE idempotency_key=? OR action_id=?', (action.idempotency_key, action.action_id)).fetchone()
            if existing:
                if existing['action_hash'] != action_hash:
                    raise Conflict('IDEMPOTENCY_PAYLOAD_CONFLICT')
                self.audit.append_event('system', 'idempotent_replay', {'action_id': action.action_id}, conn)
                return ExecutionResult(decision=PolicyDecision.model_validate_json(existing['decision']), transaction=TransactionRecord.model_validate_json(existing['record']))
            now = utcnow()
            tx = TransactionRecord(txn_id=str(uuid4()), action_id=action.action_id, mandate_id=action.mandate_id,
                                   idempotency_key=action.idempotency_key, state='intent', amount=action.amount,
                                   currency=action.currency, merchant=action.merchant, category=action.category,
                                   evidence={'action_hash': action_hash}, history=[{'from': None, 'to': 'intent', 'timestamp': now.isoformat()}], created_at=now, updated_at=now)
            self.audit.append_event('agent', 'intent', {'txn_id': tx.txn_id, 'action_id': action.action_id, 'action_hash': action_hash}, conn)
            self.audit.append_event('agent', 'self_disclosure', {'action_id': action.action_id, 'present': action.disclosure is not None,
                'disclosure_hash': digest(action.disclosure.model_dump(mode='json')) if action.disclosure else None}, conn)
            decision = self._evaluate(action, conn)
            conn.execute('INSERT INTO transactions VALUES(?,?,?,?,?,?,?)', (tx.txn_id, action.action_id, action.idempotency_key, action_hash, action.model_dump_json(), tx.model_dump_json(), decision.model_dump_json()))
            if decision.decision == 'ALLOW':
                self._settle(tx, conn)
            else:
                self._transition(tx, 'pending_approval' if decision.decision == 'REQUIRE_APPROVAL' else 'blocked', conn)
            self._save(tx, decision, conn)
            return ExecutionResult(decision=decision, transaction=tx)

    def approve(self, action_id: str, approval: Approval) -> ExecutionResult:
        with self.audit.transaction() as conn:
            row = conn.execute('SELECT * FROM transactions WHERE action_id=?', (action_id,)).fetchone()
            if not row:
                raise NotFound('ACTION_NOT_FOUND')
            tx = TransactionRecord.model_validate_json(row['record'])
            valid = (self.approval_public_key and verify_approval(approval, self.approval_public_key)
                     and approval.action_id == action_id and approval.action_hash == row['action_hash']
                     and approval.expires_at > utcnow())
            if not valid:
                raise InvalidApproval('INVALID_OR_EXPIRED_APPROVAL')
            if tx.state != 'pending_approval':
                raise Conflict('ACTION_NOT_PENDING')
            if conn.execute('SELECT 1 FROM approvals WHERE nonce=?', (approval.nonce,)).fetchone():
                raise InvalidApproval('APPROVAL_NONCE_REPLAY')
            conn.execute('INSERT INTO approvals VALUES(?)', (approval.nonce,))
            self.audit.append_event('human', 'approval', {'action_id': action_id, 'approved': approval.approved, 'approval_hash': digest(approval.model_dump(mode='json'))}, conn)
            if approval.approved:
                decision = self._evaluate(ProposedAction.model_validate_json(row['action']), conn, tx.txn_id)
                if decision.decision != 'BLOCK':
                    decision = PolicyDecision(decision='ALLOW', reasons=['HUMAN_APPROVED'], rule_ids=['HUMAN_APPROVED'], policy_pack_version=decision.policy_pack_version)
                    self._settle(tx, conn)
                else:
                    self._transition(tx, 'blocked', conn)
            else:
                decision = PolicyDecision(decision='BLOCK', reasons=['HUMAN_REJECTED'], rule_ids=['HUMAN_REJECTED'], policy_pack_version=self.gatekeeper.policy.policy_pack_version)
                self._transition(tx, 'blocked', conn, actor='human')
            self._save(tx, decision, conn)
            return ExecutionResult(decision=decision, transaction=tx)

    def lifecycle(self, txn_id: str, target: str, request: LifecycleRequest) -> TransactionRecord:
        with self.audit.transaction() as conn:
            row = conn.execute('SELECT * FROM transactions WHERE txn_id=?', (txn_id,)).fetchone()
            if not row:
                raise NotFound('TRANSACTION_NOT_FOUND')
            tx = TransactionRecord.model_validate_json(row['record'])
            if target not in {'refunded', 'disputed'}:
                raise Conflict('INVALID_LIFECYCLE_TARGET')
            settled = next((x for x in tx.history if x['to'] == 'settled'), None)
            within_window = bool(settled) and utcnow() <= datetime.fromisoformat(settled['timestamp']) + timedelta(hours=self.gatekeeper.policy.refund_window_hours)
            if target == 'refunded':
                self.audit.append_event('system', 'policy_check', {'txn_id': txn_id, 'rule_id': 'REFUND_WINDOW', 'passed': within_window}, conn)
                if not within_window:
                    # Return to caller after a committed denial event.
                    error = Conflict('REFUND_WINDOW_EXPIRED')
                else:
                    error = None
            else:
                error = None
            if error is None:
                self._transition(tx, target, conn, actor='human')
                # Arbitrary free text is retained only as a digest to prevent secrets in logs.
                evidence = {'request_hash': digest(request.model_dump(mode='json')), 'state': target}
                tx.evidence.setdefault('lifecycle', []).append(evidence)
                self.audit.append_event('human', 'lifecycle_evidence', {'txn_id': txn_id, **evidence}, conn)
                self._save(tx, PolicyDecision.model_validate_json(row['decision']), conn)
        if error:
            raise error
        return tx

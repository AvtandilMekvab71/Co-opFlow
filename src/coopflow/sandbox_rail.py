"""Local payment simulator. Spend reservations, state, and audit commit together."""
from datetime import datetime, timedelta
from decimal import Decimal
import json
from uuid import uuid4

from .audit_log import AuditLog
from .crypto import action_digest, digest, sign_mandate, verify_approval
from .gatekeeper import Gatekeeper, fail_closed
from .scanner import Scanner
from .schemas import (ActionType, AgentIdentity, Approval, ExecutionResult, LifecycleRequest, Mandate, MandateTerms,
                      PolicyDecision, ProposedAction, ScanResult, TransactionRecord, TransactionState, utcnow)


class Conflict(ValueError):
    pass


class NotFound(ValueError):
    pass


class InvalidApproval(ValueError):
    pass


class SandboxRail:
    transitions = {
        'PENDING': {'AWAITING_APPROVAL', 'SUCCEEDED', 'BLOCKED', 'REFUNDED'},
        'AWAITING_APPROVAL': {'SUCCEEDED', 'BLOCKED', 'REFUNDED'},
        'SUCCEEDED': {'REFUNDED'},
    }

    def __init__(self, audit: AuditLog, gatekeeper: Gatekeeper, signing_key: str, approval_public_key: str | None):
        self.audit, self.gatekeeper = audit, gatekeeper
        self.signing_key, self.approval_public_key = signing_key, approval_public_key
        self.gatekeeper.audit = audit

    def register_identity(self, identity: AgentIdentity):
        """Trusted local sandbox provisioning; never accepts LLM identity evidence."""
        import base64
        identity = AgentIdentity.model_validate(identity.model_dump(mode='json'))
        if len(base64.b64decode(identity.public_key, validate=True)) != 32:
            raise ValueError('INVALID_IDENTITY_KEY')
        with self.audit.transaction() as conn:
            self._register_identity(identity, conn)

    def _register_identity(self, identity, conn):
        if conn.execute('SELECT 1 FROM agents WHERE agent_id=?', (identity.agent_id,)).fetchone():
            raise Conflict('AGENT_ALREADY_REGISTERED')
        conn.execute('INSERT INTO agents VALUES(?,?)', (identity.agent_id, identity.model_dump_json()))
        self.audit.append_event('system', 'agent_registered', {'agent_id': identity.agent_id,
            'identity_hash': digest(identity.model_dump(mode='json'))}, conn)

    def revoke_mandate(self, mandate_id):
        with self.audit.transaction() as conn:
            if self._mandate(mandate_id, conn) is None:
                raise NotFound('MANDATE_NOT_FOUND')
            conn.execute('INSERT OR IGNORE INTO mandate_revocations VALUES(?)', (mandate_id,))
            self.audit.append_event('system', 'mandate_revoked', {'mandate_id': mandate_id, 'rule_ids': ['16']}, conn)

    def create_mandate(self, terms: MandateTerms) -> Mandate:
        if terms.expires_at <= utcnow():
            raise Conflict('MANDATE_ALREADY_EXPIRED')
        mandate = sign_mandate(terms, self.signing_key)
        with self.audit.transaction() as conn:
            if conn.execute('SELECT 1 FROM mandates WHERE mandate_id=?', (mandate.mandate_id,)).fetchone():
                raise Conflict('MANDATE_ID_EXISTS')
            existing_agent = conn.execute('SELECT record FROM agents WHERE agent_id=?', (terms.agent_id,)).fetchone()
            if existing_agent is None:
                # Mandate issuance is explicitly a trusted sandbox setup endpoint.
                self._register_identity(AgentIdentity(agent_id=terms.agent_id, operator='sandbox',
                    principal=terms.principal, public_key=self.gatekeeper.mandate_public_key, created_at=utcnow()), conn)
            elif AgentIdentity.model_validate_json(existing_agent['record']).principal != terms.principal:
                raise Conflict('AGENT_PRINCIPAL_MISMATCH')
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
            if (tx.action_type != ActionType.PAY or tx.amount is None or tx.mandate_id != mandate_id
                or tx.txn_id == exclude_txn or tx.state not in {'SUCCEEDED', 'AWAITING_APPROVAL'}):
                continue
            session += tx.amount
            settled = next((x for x in tx.history if x['to'] in {'SUCCEEDED', 'settled'}), None)
            charged_at = datetime.fromisoformat(settled['timestamp']) if settled else tx.created_at
            if charged_at.date() == today:
                period += tx.amount
        return session, period

    def _find_existing(self, action, conn):
        row = conn.execute('SELECT t.* FROM transactions t JOIN idempotency_index i ON t.txn_id=i.txn_id '
            'WHERE i.mandate_id=? AND i.idempotency_key=?', (action.mandate_id or '', action.idempotency_key)).fetchone()
        if row:
            return row
        # Legacy rows are retained without rewriting their original hashes or keys.
        return conn.execute('SELECT * FROM transactions WHERE action_id=? OR '
            '(idempotency_key=? AND json_extract(record,\'$.mandate_id\') IS ?)',
            (action.action_id, action.idempotency_key, action.mandate_id)).fetchone()

    def _scan(self, action, scan_result=None):
        if scan_result is not None:
            return ScanResult.model_validate(scan_result.model_dump(mode='json'))
        scan = Scanner.scan({'merchant': action.merchant, 'category': action.category})
        if action.source_context_hash:
            scan.excerpts_hash = action.source_context_hash
        return scan

    def _evaluate(self, action, conn, exclude_txn=None, scan_result=None, gatekeeper=None):
        evaluator = gatekeeper or self.gatekeeper
        mandate = self._mandate(action.mandate_id, conn)
        checks = []
        identity_id = action.disclosure.agent_id if action.disclosure else (mandate.agent_id if mandate else None)
        row = conn.execute('SELECT record FROM agents WHERE agent_id=?', (identity_id,)).fetchone()
        identity = AgentIdentity.model_validate_json(row['record']) if row else None
        original_row = conn.execute('SELECT record FROM transactions WHERE txn_id=?', (action.original_txn_id,)).fetchone()
        original = TransactionRecord.model_validate_json(original_row['record']) if original_row else None
        recent = 0
        evaluated_at = utcnow()
        for row in conn.execute('SELECT record FROM transactions'):
            tx = TransactionRecord.model_validate_json(row['record'])
            payment_time = tx.updated_at if tx.state == 'SUCCEEDED' else tx.created_at
            if (tx.action_type == ActionType.PAY and tx.txn_id != exclude_txn
                and tx.mandate_id == action.mandate_id and tx.state in {'SUCCEEDED', 'AWAITING_APPROVAL'}
                and payment_time >= evaluated_at - timedelta(seconds=evaluator.policy.velocity_window_seconds)):
                recent += 1
        existing = None if exclude_txn else self._find_existing(action, conn)
        revoked = conn.execute('SELECT 1 FROM mandate_revocations WHERE mandate_id=?', (action.mandate_id,)).fetchone() is not None
        decision = evaluator.evaluate(action, mandate, *self._spend(action.mandate_id, conn, exclude_txn),
            identity=identity, scan_result=self._scan(action, scan_result), revoked=revoked,
            original_transaction=original, duplicate_ref=existing['txn_id'] if existing else None,
            recent_payment_count=recent, now=evaluated_at, checks=checks, conn=conn)
        for check in checks:
            self.audit.append_event('system', 'policy_check', {'action_id': action.action_id,
                'task_id': action.task_id,
                'rule_ids': [check['rule_id']], 'stage': 'EVALUATING', **check}, conn)
        return decision

    def evaluate(self, action: ProposedAction) -> PolicyDecision:
        try:
            with self.audit.transaction() as conn:
                return self._evaluate(action, conn)
        except Exception:
            decision = fail_closed()
            try:
                self.gatekeeper._record(action, decision, None)
            except Exception:
                pass
            return decision

    def _transition(self, tx, state, conn, actor='system'):
        if state not in self.transitions.get(tx.state, set()):
            raise Conflict('INVALID_STATE_TRANSITION')
        previous = tx.state
        tx.state, tx.updated_at = state, utcnow()
        tx.history.append({'from': previous, 'to': state, 'timestamp': tx.updated_at.isoformat()})
        if state == 'AWAITING_APPROVAL':
            tx.evidence['approval_deadline'] = (tx.created_at + timedelta(
                seconds=self.gatekeeper.policy.approval_ttl_seconds)).isoformat()
        if state == 'SUCCEEDED' and tx.action_type == ActionType.PAY:
            tx.evidence['sandbox_receipt'] = {'reference': 'TBC-SBX-' + uuid4().hex, 'status': 'SIMULATED', 'settled_at': tx.updated_at.isoformat()}
        self.audit.append_event(actor, 'state_transition', {'task_id': tx.task_id, 'stage': 'rail',
            'txn_id': tx.txn_id, 'action_id': tx.action_id, 'from': previous, 'to': state}, conn)

    def _settle(self, tx, conn):
        for phase in ('authorized', 'captured'):
            self.audit.append_event('system', 'rail_phase', {'task_id': tx.task_id, 'stage': 'rail', 'txn_id': tx.txn_id, 'phase': phase}, conn)
        self._transition(tx, 'SUCCEEDED', conn)

    def _perform(self, tx, action, conn):
        if action.action_type == ActionType.PAY:
            self._settle(tx, conn)
        elif action.action_type == ActionType.REFUND:
            row = conn.execute('SELECT * FROM transactions WHERE txn_id=?', (action.original_txn_id,)).fetchone()
            original = TransactionRecord.model_validate_json(row['record'])
            self._transition(original, 'REFUNDED', conn, actor='human')
            original.evidence['refund_txn_id'] = tx.txn_id
            self._save(original, self._read_decision(row), conn)
            self._transition(tx, 'REFUNDED', conn, actor='human')
            tx.evidence['original_txn_id'] = original.txn_id
        elif action.action_type == ActionType.OPEN_DISPUTE:
            case = str(uuid4())
            conn.execute('INSERT INTO dispute_cases VALUES(?,?,?,?)',
                (case, action.action_id, action.original_txn_id, action.source_context_hash or digest({})))
            tx.evidence['dispute_case_id'] = case
            self.audit.append_event('human', 'dispute_opened', {'task_id': tx.task_id, 'txn_id': tx.txn_id, 'case_id': case,
                'evidence_hash': action.source_context_hash, 'rule_ids': ['10']}, conn)
            self._transition(tx, 'SUCCEEDED', conn)
        else:
            self._transition(tx, 'SUCCEEDED', conn)

    @staticmethod
    def _read_decision(row):
        from .schemas import PolicyDecision
        return PolicyDecision.model_validate_json(row['decision'])

    def _save(self, tx, decision, conn):
        conn.execute('UPDATE transactions SET record=?,decision=? WHERE txn_id=?', (tx.model_dump_json(), decision.model_dump_json(), tx.txn_id))

    def execute(self, action: ProposedAction, *, expected_mandate: Mandate | None = None, scan_result=None) -> ExecutionResult:
        with self.audit.transaction() as conn:
            if expected_mandate is not None:
                stored = self._mandate(action.mandate_id, conn)
                if stored is None or stored != expected_mandate:
                    raise InvalidApproval('MANDATE_MISMATCH')
            return self._execute(action, conn, scan_result)

    def _execute(self, action, conn, scan_result=None, *, defer_execution=False):
        action = ProposedAction.model_validate(action.model_dump(mode='json'))
        action_hash = action_digest(action)
        existing = self._find_existing(action, conn)
        if existing:
            if existing['action_hash'] != action_hash and action_digest(ProposedAction.model_validate_json(existing['action'])) != action_hash:
                raise Conflict('IDEMPOTENCY_PAYLOAD_CONFLICT')
            decision = self._evaluate(action, conn, scan_result=scan_result)
            return ExecutionResult(decision=decision, transaction=TransactionRecord.model_validate_json(existing['record']))
        now = utcnow()
        tx = TransactionRecord(txn_id=str(uuid4()), action_id=action.action_id, mandate_id=action.mandate_id,
                               task_id=action.task_id,
                               idempotency_key=action.idempotency_key, state='PENDING', amount=action.amount,
                               action_type=action.action_type, original_txn_id=action.original_txn_id,
                               currency=action.currency, merchant=action.merchant, category=action.category,
                               evidence={'action_hash': action_hash, 'scan_result': self._scan(action, scan_result).model_dump(mode='json')},
                               history=[{'from': None, 'to': 'PENDING', 'timestamp': now.isoformat()}], created_at=now, updated_at=now)
        self.audit.append_event('agent', 'intent', {'task_id': action.task_id, 'txn_id': tx.txn_id, 'action_id': action.action_id, 'action_hash': action_hash}, conn)
        self.audit.append_event('agent', 'self_disclosure', {'task_id': action.task_id, 'action_id': action.action_id, 'present': action.disclosure is not None,
            'disclosure_hash': digest(action.disclosure.model_dump(mode='json')) if action.disclosure else None}, conn)
        decision = self._evaluate(action, conn, scan_result=scan_result)
        storage_key = digest([action.mandate_id, action.idempotency_key])
        conn.execute('INSERT INTO transactions VALUES(?,?,?,?,?,?,?)', (tx.txn_id, action.action_id, storage_key, action_hash, action.model_dump_json(), tx.model_dump_json(), decision.model_dump_json()))
        conn.execute('INSERT INTO idempotency_index VALUES(?,?,?)', (action.mandate_id or '', action.idempotency_key, tx.txn_id))
        if decision.decision == 'ALLOW':
            if not defer_execution:
                self._perform(tx, action, conn)
        elif decision.decision != 'ASK':
            self._transition(tx, 'AWAITING_APPROVAL' if decision.decision == 'REQUIRE_APPROVAL' else 'BLOCKED', conn)
        self._save(tx, decision, conn)
        return ExecutionResult(decision=decision, transaction=tx)

    def approve(self, action_id: str, approval: Approval, *, conn=None, on_execute=None) -> ExecutionResult:
        if conn is None:
            with self.audit.transaction() as connection:
                return self.approve(action_id, approval, conn=connection, on_execute=on_execute)
        return self._approve(action_id, approval, conn, on_execute)

    def _approve(self, action_id, approval, conn, on_execute=None):
        row = conn.execute('SELECT * FROM transactions WHERE action_id=?', (action_id,)).fetchone()
        if not row:
            raise NotFound('ACTION_NOT_FOUND')
        tx = TransactionRecord.model_validate_json(row['record'])
        if tx.state != 'AWAITING_APPROVAL':
            raise Conflict('ACTION_NOT_PENDING')
        timeout = self._timeout(tx, row, conn)
        if timeout is not None:
            return timeout
        valid = (self.approval_public_key and verify_approval(approval, self.approval_public_key)
                 and approval.action_id == action_id and approval.action_hash == row['action_hash']
                 and approval.expires_at > utcnow())
        if not valid:
            raise InvalidApproval('INVALID_OR_EXPIRED_APPROVAL')
        if conn.execute('SELECT 1 FROM approvals WHERE nonce=?', (approval.nonce,)).fetchone():
            raise InvalidApproval('APPROVAL_NONCE_REPLAY')
        conn.execute('INSERT INTO approvals VALUES(?)', (approval.nonce,))
        self.audit.append_event('human', 'approval', {'task_id': tx.task_id, 'action_id': action_id, 'approved': approval.approved, 'approval_hash': digest(approval.model_dump(mode='json'))}, conn)
        if approval.approved:
            action = ProposedAction.model_validate_json(row['action'])
            scan = ScanResult.model_validate(tx.evidence['scan_result']) if 'scan_result' in tx.evidence else None
            decision = self._evaluate(action, conn, tx.txn_id, scan_result=scan)
            if decision.decision in {'ALLOW', 'REQUIRE_APPROVAL'}:
                decision.decision = 'ALLOW'
                decision.reasons = ['HUMAN_APPROVED']
                decision.approval_ttl_seconds = None
                if on_execute:
                    on_execute()
                self._perform(tx, action, conn)
            else:
                self._transition(tx, 'BLOCKED', conn)
        else:
            decision = self._read_decision(row)
            decision.decision = 'BLOCK'
            decision.reasons = ['HUMAN_REJECTED']
            decision.approval_ttl_seconds = None
            self._transition(tx, 'BLOCKED', conn, actor='human')
        self.audit.append_event('human', 'approval_decision', {'task_id': tx.task_id, 'action_id': action_id,
            'stage': 'EVALUATING', **decision.model_dump(mode='json')}, conn)
        self._save(tx, decision, conn)
        return ExecutionResult(decision=decision, transaction=tx)

    def execute_prepared(self, action, transaction, conn):
        """Recheck stored intent atomically before executing a tracker reservation."""
        row = conn.execute('SELECT * FROM transactions WHERE txn_id=?', (transaction.txn_id,)).fetchone()
        stored = TransactionRecord.model_validate_json(row['record'])
        if stored.state != 'PENDING' or row['action_hash'] != action_digest(action):
            raise Conflict('ACTION_NOT_EXECUTABLE')
        scan = ScanResult.model_validate(stored.evidence['scan_result'])
        decision = self._evaluate(action, conn, stored.txn_id, scan_result=scan)
        if decision.decision == 'ALLOW':
            self._perform(stored, action, conn)
        elif decision.decision == 'REQUIRE_APPROVAL':
            self._transition(stored, 'AWAITING_APPROVAL', conn)
        elif decision.decision == 'BLOCK':
            self._transition(stored, 'BLOCKED', conn)
        self._save(stored, decision, conn)
        return ExecutionResult(decision=decision, transaction=stored)

    def _timeout(self, tx, row, conn, now=None):
        decision = self.gatekeeper.enforce_approval_timeout(tx, now=now)
        if decision is None:
            return None
        self._transition(tx, 'BLOCKED', conn)
        self._save(tx, decision, conn)
        self.audit.append_event('system', 'approval_timeout', {'task_id': tx.task_id, 'action_id': tx.action_id,
            'stage': 'EVALUATING', **decision.model_dump(mode='json')}, conn)
        return ExecutionResult(decision=decision, transaction=tx)

    def enforce_approval_timeout(self, action_id, *, now=None):
        with self.audit.transaction() as conn:
            row = conn.execute('SELECT * FROM transactions WHERE action_id=?', (action_id,)).fetchone()
            if not row:
                raise NotFound('ACTION_NOT_FOUND')
            return self._timeout(TransactionRecord.model_validate_json(row['record']), row, conn, now)

    def lifecycle(self, txn_id: str, target: str, request: LifecycleRequest) -> TransactionRecord:
        with self.audit.transaction() as conn:
            row = conn.execute('SELECT * FROM transactions WHERE txn_id=?', (txn_id,)).fetchone()
            if not row:
                raise NotFound('TRANSACTION_NOT_FOUND')
            tx = TransactionRecord.model_validate_json(row['record'])
            if target not in {'refunded', 'disputed'}:
                raise Conflict('INVALID_LIFECYCLE_TARGET')
            if tx.action_type != ActionType.PAY:
                raise Conflict('ORIGINAL_TRANSACTION_NOT_PAYMENT')
            original_action = ProposedAction.model_validate_json(row['action'])
            action_type = ActionType.REFUND if target == 'refunded' else ActionType.OPEN_DISPUTE
            evidence_hash = digest(request.model_dump(mode='json'))
            reference = digest([txn_id, target, evidence_hash])
            disclosure = original_action.disclosure.model_copy(update={'intent': action_type, 'ts': utcnow()}) if original_action.disclosure else None
            action = original_action.model_copy(update={'action_id': reference, 'idempotency_key': reference,
                'action_type': action_type, 'parent_action_id': original_action.action_id,
                'original_txn_id': txn_id, 'disclosure': disclosure, 'source_context_hash': evidence_hash, 'ts': utcnow()})
            result = self._execute(action, conn)
            self.audit.append_event('human', 'lifecycle_evidence', {'txn_id': result.transaction.txn_id,
                'request_hash': evidence_hash, 'rule_ids': result.decision.rule_ids}, conn)
            return result.transaction

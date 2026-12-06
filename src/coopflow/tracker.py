"""Durable tenant-local tasks, issues and stage events, committed with the audit."""
from contextlib import closing
from uuid import uuid4

from .crypto import action_digest, digest
from .gatekeeper import Gatekeeper, fail_closed
from .output_guard import OutputGuard
from .planning import ROOT, plan_task, prepare_task_plan, scenario
from .sandbox_rail import Conflict, InvalidApproval, NotFound
from .schemas import (Approval, ApprovalChallenge, IssuePatch, ProposedAction, ScanResult,
    StageEvent, TaskCreate, TaskReplay, TraceCard, TrackedIssue, TrackedTask, utcnow)
from .tenants import load_policy


class TaskTracker:
    transitions = {
        'SUBMITTED': {'DISCLOSED', 'FAILED'}, 'DISCLOSED': {'SCANNING', 'FAILED'},
        'SCANNING': {'EVALUATING', 'FAILED'},
        'EVALUATING': {'AWAITING_CLARIFICATION', 'AWAITING_APPROVAL', 'BLOCKED', 'EXECUTING', 'FAILED'},
        'AWAITING_CLARIFICATION': {'DISCLOSED', 'BLOCKED', 'FAILED'},
        'AWAITING_APPROVAL': {'EXECUTING', 'BLOCKED', 'EXPIRED', 'FAILED'},
        'EXECUTING': {'SUCCEEDED', 'FAILED', 'AWAITING_APPROVAL'},
        'SUCCEEDED': {'AUDITED'}, 'BLOCKED': {'AUDITED'}, 'FAILED': {'AUDITED'}, 'EXPIRED': {'AUDITED'},
    }

    def __init__(self, rail):
        self.rail, self.audit = rail, rail.audit
        self.tenant_id = rail.gatekeeper.policy.tenant_id

    def _save(self, task, conn):
        conn.execute('UPDATE tasks SET record=? WHERE task_id=?',
                     (task.model_dump_json(exclude={'issues'}), task.task_id))

    def _read(self, task_id, conn):
        row = conn.execute('SELECT record FROM tasks WHERE task_id=?', (task_id,)).fetchone()
        if row is None:
            raise NotFound('TASK_NOT_FOUND')
        task = TrackedTask.model_validate_json(row['record'])
        if task.transaction is not None:
            current = conn.execute('SELECT record FROM transactions WHERE txn_id=?', (task.transaction.txn_id,)).fetchone()
            if current:
                from .schemas import TransactionRecord
                task.transaction = TransactionRecord.model_validate_json(current['record'])
        task.issues = [TrackedIssue.model_validate_json(row['record']) for row in conn.execute(
            'SELECT record FROM issues WHERE task_id=? ORDER BY rowid', (task_id,))]
        return task

    def get(self, task_id):
        with closing(self.audit.connect()) as conn:
            conn.execute('BEGIN')
            return self._read(task_id, conn)

    def list(self, status=None):
        with closing(self.audit.connect()) as conn:
            conn.execute('BEGIN')
            items = [self._read(row['task_id'], conn) for row in conn.execute('SELECT task_id FROM tasks ORDER BY rowid')]
        items = [self.expire_due(item.task_id) if item.state == 'AWAITING_APPROVAL' else item for item in items]
        return [item for item in items if status is None or status.upper() in {item.state, item.outcome}]

    def _stage(self, task, state, stage, conn, *, initial=False):
        if not initial and state not in self.transitions.get(task.state, set()):
            raise Conflict('INVALID_TASK_TRANSITION')
        task.state, task.updated_at = state, utcnow()
        rules = task.decision.rule_ids if task.decision else []
        event = self.audit.append_event('system', 'task_stage', {'task_id': task.task_id,
            'action_id': task.action_id, 'stage': stage, 'state': state, 'rule_ids': rules}, conn)
        item = StageEvent(id=event.seq, task_id=task.task_id, state=state, stage=stage,
            timestamp=event.timestamp, rule_ids=rules, audit_event_id=event.event_id)
        conn.execute('INSERT INTO task_events VALUES(?,?,?)', (event.seq, task.task_id, item.model_dump_json()))
        self._save(task, conn)

    def _checkpoint(self, task, conn):
        self.audit.append_event('system', 'task_checkpoint', {'task_id': task.task_id,
            'action_id': task.action_id, 'stage': 'audit', 'state': task.state,
            'rule_ids': task.decision.rule_ids if task.decision else []}, conn)
        self._save(task, conn)

    def _finish(self, task, outcome, conn):
        task.outcome = outcome
        self._stage(task, outcome, 'rail' if outcome == 'SUCCEEDED' else 'block', conn)
        self._stage(task, 'AUDITED', 'audit', conn)

    def _issue(self, task, kind, rules, conn, severity='WARN'):
        row = conn.execute('SELECT issue_id FROM issues WHERE task_id=? AND action_id=? AND type=?',
            (task.task_id, task.action_id or '', kind)).fetchone()
        if row:
            return
        issue = TrackedIssue(issue_id=uuid4().hex, task_id=task.task_id, tenant_id=self.tenant_id,
            action_id=task.action_id, type=kind, severity=severity, rule_ids=rules)
        conn.execute('INSERT INTO issues VALUES(?,?,?,?,?)',
            (issue.issue_id, task.task_id, task.action_id or '', kind, issue.model_dump_json()))
        self.audit.append_event('system', 'issue_opened', {'task_id': task.task_id, 'issue_id': issue.issue_id,
            'issue_type': kind, 'stage': 'issues', 'rule_ids': rules}, conn)

    def _decision_issues(self, task, conn):
        rules = task.decision.rule_ids
        if task.decision.decision == 'REQUIRE_APPROVAL':
            self._issue(task, 'APPROVAL_PENDING', rules, conn, 'INFO')
        if task.decision.decision == 'ASK':
            self._issue(task, 'CLARIFICATION_NEEDED', rules, conn, 'INFO')
        if set(rules) & {'14', '15', '16', '19'}:
            self._issue(task, 'SECURITY_ALERT', rules, conn, 'CRITICAL' if set(rules) & {'15', '16', '19'} else 'WARN')
        if '17' in rules:
            self._issue(task, 'SYSTEM_FAULT', rules, conn, 'CRITICAL')
        if '18' in rules:
            self._issue(task, 'DUPLICATE', rules, conn, 'INFO')
        if '9a' in rules:
            self._issue(task, 'REFUND_REVIEW', rules, conn)
        if set(rules) & {'5', '7', '8', '9b'}:
            self._issue(task, 'POLICY_VIOLATION', rules, conn)

    def _resolve(self, task, types, conn):
        for row in conn.execute('SELECT record FROM issues WHERE task_id=?', (task.task_id,)).fetchall():
            issue = TrackedIssue.model_validate_json(row['record'])
            if issue.type in types and issue.status != 'RESOLVED':
                issue.status, issue.updated_at = 'RESOLVED', utcnow()
                conn.execute('UPDATE issues SET record=? WHERE issue_id=?', (issue.model_dump_json(), issue.issue_id))
                self.audit.append_event('system', 'issue_resolved', {'task_id': task.task_id,
                    'issue_id': issue.issue_id, 'stage': 'issues', 'rule_ids': issue.rule_ids}, conn)

    def _respond(self, task, conn, candidate=None):
        templates = {'ALLOW': 'Sandbox action finished.', 'REQUIRE_APPROVAL': 'Human review is required.',
                     'ASK': 'Please answer the clarification question.', 'BLOCK': 'The request was blocked.'}
        text = templates[task.decision.decision]
        guard = OutputGuard(self.audit).check(candidate if candidate is not None else text,
            task.transaction, task_id=task.task_id, conn=conn)
        if '17' in guard.rule_ids:
            raise RuntimeError('OUTPUT_AUDIT_UNAVAILABLE')
        task.output_guard = guard.model_copy(update={'safe_text': None})
        task.response = text if guard.decision == 'ALLOW' else 'Response withheld by the output guard.'
        if guard.issue_type:
            self._issue(task, guard.issue_type, guard.rule_ids, conn, 'CRITICAL' if '19' in guard.rule_ids else 'WARN')
        self._save(task, conn)

    def _new(self, request, task_id, conn):
        task = TrackedTask(task_id=task_id, tenant_id=self.tenant_id, mandate_id=request.mandate_id,
            text='[source text withheld; SHA-256 retained]', text_hash=digest(request.text),
            scenario_id=request.scenario_id, state='SUBMITTED')
        conn.execute('INSERT INTO tasks VALUES(?,?)', (task_id, task.model_dump_json()))
        self._stage(task, 'SUBMITTED', 'submitted', conn, initial=True)
        return task

    def create(self, request):
        task_id = uuid4().hex
        try:
            # Never hold SQLite's write reservation or a read snapshot over an LLM request.
            with closing(self.audit.connect()) as conn:
                conn.execute('BEGIN')
                mandate = self.rail._mandate(request.mandate_id, conn)
                actor_id = mandate.agent_id if mandate else request.agent_id
                row = conn.execute('SELECT record FROM agents WHERE agent_id=?', (actor_id,)).fetchone()
                from .schemas import AgentIdentity
                identity = AgentIdentity.model_validate_json(row['record']) if row else None
                offline = plan_task(request, mandate, task_id, conn, identity)
            action, scan, spec = prepare_task_plan(request, mandate, identity, task_id, offline,
                on_disclosure=lambda disclosure: self.audit.append_event('agent', 'planner_self_disclosure',
                    {'task_id':task_id, 'stage':'planning', 'disclosure_hash':digest(disclosure.model_dump(mode='json'))}))
            with self.audit.transaction() as conn:
                task = self._new(request, task_id, conn)
                self.audit.append_event('system', 'task_planned', {'task_id':task_id, 'stage':'planning',
                    'mode':spec['planner_mode'], 'provider':spec.get('planner_provider'),
                    'tool_sequence':spec.get('tool_sequence', []), 'fallback_reason':spec.get('fallback_reason'),
                    'source_hash':task.text_hash}, conn)
                self._run(task, action, scan, request.text, conn, spec=spec)
                return self._read(task_id, conn)
        except (Conflict, NotFound, InvalidApproval):
            raise
        except Exception:
            # The failed transaction, including any simulated movement, rolled back.
            # If the audit itself is unavailable, this second transaction also fails closed.
            with self.audit.transaction() as conn:
                task = self._new(request, task_id, conn)
                task.decision = fail_closed()
                self.audit.append_event('system', 'task_planning_or_execution_failed',
                    {'task_id':task_id, 'stage':'planning', 'rule_ids':['17'], 'source_hash':task.text_hash}, conn)
                self._decision_issues(task, conn)
                self._finish(task, 'FAILED', conn)
                self._checkpoint(task, conn)
                return self._read(task_id, conn)

    def submit_proposal(self, text, action, scan, *, expected_mandate=None, candidate=None):
        """Adapter for the original /agent/run contract, including old transaction envelopes."""
        with self.audit.transaction() as conn:
            if expected_mandate is not None and self.rail._mandate(action.mandate_id, conn) != expected_mandate:
                raise InvalidApproval('MANDATE_MISMATCH')
            row = conn.execute('SELECT task_id,action FROM task_actions WHERE action_id=?', (action.action_id,)).fetchone()
            if row:
                original_action = ProposedAction.model_validate_json(row['action'])
                action.task_id = original_action.task_id
                if action_digest(action) != action_digest(original_action):
                    raise Conflict('IDEMPOTENCY_PAYLOAD_CONFLICT')
                task = self._read(row['task_id'], conn)
                decision = self.rail._evaluate(action, conn, scan_result=scan)
                self._issue(task, 'DUPLICATE', ['18'], conn, 'INFO')
                return task.model_copy(update={'decision': decision, 'response': 'Duplicate request blocked.'})
            task_id = uuid4().hex
            request = TaskCreate(tenant_id=self.tenant_id, mandate_id=action.mandate_id, text=text)
            task = self._new(request, task_id, conn)
            action.task_id = task_id
            self._run(task, action, scan, text, conn, keep_transaction=True, candidate=candidate)
            return self._read(task_id, conn)

    def _run(self, task, action, scan, text, conn, *, spec=None, keep_transaction=False, candidate=None):
        spec = spec or {}
        task.action_id = action.action_id
        self._stage(task, 'DISCLOSED', 'self_disclosure', conn)
        self.audit.append_event('agent', 'self_disclosure', {'task_id': task.task_id, 'action_id': action.action_id,
            'stage': 'self_disclosure', 'disclosure_hash': digest(action.disclosure.model_dump(mode='json')) if action.disclosure else None}, conn)
        self._stage(task, 'SCANNING', 'scanner', conn)
        self.audit.append_event('system', 'input_scan', {'task_id': task.task_id, 'action_id': action.action_id,
            'stage': 'scanner', **scan.model_dump(mode='json')}, conn)
        self._stage(task, 'EVALUATING', 'gatekeeper', conn)
        request_guard = OutputGuard(self.audit).check('', request_text=text, task_id=task.task_id, conn=conn)
        refused = request_guard.decision == 'BLOCK'
        if refused:
            rule = request_guard.rule_ids[0]
            task.decision = self.rail.gatekeeper.decision('BLOCK', rule)
            self.rail.gatekeeper._record(action, task.decision, conn)
            task.output_guard = request_guard.model_copy(update={'safe_text': None})
        else:
            task.decision = self.rail._evaluate(action, conn, scan_result=scan)
            prior = conn.execute('SELECT action_id,txn_id FROM task_actions WHERE '
                'json_extract(action,\'$.mandate_id\') IS ? AND json_extract(action,\'$.idempotency_key\')=? '
                'ORDER BY rowid LIMIT 1', (action.mandate_id, action.idempotency_key)).fetchone()
            if prior and task.decision.primary_rule_id not in {'16', '17'}:
                task.decision = self.rail.gatekeeper.decision('BLOCK', '18',
                    original_transaction_ref=prior['txn_id'] or prior['action_id'])
                self.rail.gatekeeper._record(action, task.decision, conn)
        if not refused and (task.decision.decision in {'ALLOW', 'REQUIRE_APPROVAL'} or keep_transaction):
            prepared = self.rail._execute(action, conn, scan, defer_execution=True)
            task.decision, task.transaction = prepared.decision, prepared.transaction
        elif task.decision.original_transaction_ref:
            row = conn.execute('SELECT record FROM transactions WHERE txn_id=?', (task.decision.original_transaction_ref,)).fetchone()
            if row:
                from .schemas import TransactionRecord
                task.transaction = TransactionRecord.model_validate_json(row['record'])
        conn.execute('INSERT OR IGNORE INTO task_actions VALUES(?,?,?,?,?,?)', (action.action_id, task.task_id,
            action.model_dump_json(), scan.model_dump_json(), task.decision.model_dump_json(),
            task.transaction.txn_id if task.transaction else None))
        self._decision_issues(task, conn)
        if task.decision.decision == 'ALLOW':
            self._stage(task, 'EXECUTING', 'rail', conn)
            result = self.rail.execute_prepared(action, task.transaction, conn)
            task.decision, task.transaction = result.decision, result.transaction
            if result.decision.decision != 'ALLOW':
                self._decision_issues(task, conn)
                self._finish(task, 'FAILED', conn)
            else:
                self._finish(task, 'SUCCEEDED', conn)
        elif task.decision.decision == 'REQUIRE_APPROVAL':
            tx = task.transaction
            task.approval_challenge = ApprovalChallenge(action_id=action.action_id,
                action_hash=tx.evidence['action_hash'], expires_at=tx.evidence['approval_deadline'], nonce=uuid4().hex)
            self._stage(task, 'AWAITING_APPROVAL', 'approval', conn)
        elif task.decision.decision == 'ASK':
            self._stage(task, 'AWAITING_CLARIFICATION', 'ask', conn)
        else:
            self._finish(task, 'FAILED' if '17' in task.decision.rule_ids else 'BLOCKED', conn)
        if refused:
            task.response = 'The request was refused by the output guard.'
        else:
            self._respond(task, conn, candidate if candidate is not None else spec.get('agent_response'))
        self._checkpoint(task, conn)

    def approve(self, task_id, request):
        try:
            with self.audit.transaction() as conn:
                task = self._read(task_id, conn)
                if task.state != 'AWAITING_APPROVAL' or task.approval_challenge is None:
                    raise Conflict('TASK_NOT_AWAITING_APPROVAL')
                packet = task.approval_challenge.model_dump()
                approval = Approval(**packet, approved=request.approve, signature=request.signature)
                return self._approve(task, approval, conn)
        except (Conflict, InvalidApproval, NotFound):
            raise
        except Exception:
            return self._fail_existing(task_id)

    def approve_full(self, task_id, approval):
        try:
            with self.audit.transaction() as conn:
                return self._approve(self._read(task_id, conn), approval, conn)
        except (Conflict, InvalidApproval, NotFound):
            raise
        except Exception:
            return self._fail_existing(task_id)

    def _fail_existing(self, task_id):
        with self.audit.transaction() as conn:
            task = self._read(task_id, conn)
            if task.state == 'AUDITED':
                return task
            task.decision = fail_closed()
            task.approval_challenge = None
            task.response = 'Task failed safely.'
            if task.transaction and task.transaction.state == 'AWAITING_APPROVAL':
                self.rail._transition(task.transaction, 'BLOCKED', conn)
                self.rail._save(task.transaction, task.decision, conn)
            self._decision_issues(task, conn)
            self._resolve(task, {'APPROVAL_PENDING', 'REFUND_REVIEW', 'CLARIFICATION_NEEDED'}, conn)
            self._finish(task, 'FAILED', conn)
            self._checkpoint(task, conn)
            return self._read(task_id, conn)

    def _approve(self, task, approval, conn):
        if task.state != 'AWAITING_APPROVAL' or approval.action_id != task.action_id:
            raise Conflict('TASK_NOT_AWAITING_APPROVAL')
        result = self.rail.approve(task.action_id, approval, conn=conn,
            on_execute=lambda: self._stage(task, 'EXECUTING', 'rail', conn))
        task.decision, task.transaction, task.approval_challenge = result.decision, result.transaction, None
        self._resolve(task, {'APPROVAL_PENDING', 'REFUND_REVIEW'}, conn)
        if result.decision.decision == 'ALLOW':
            self._finish(task, 'SUCCEEDED', conn)
        else:
            self._decision_issues(task, conn)
            self._finish(task, 'EXPIRED' if '20' in result.decision.rule_ids else 'BLOCKED', conn)
        self._respond(task, conn)
        self._checkpoint(task, conn)
        return self._read(task.task_id, conn)

    def clarify(self, task_id, answer):
        try:
            return self._clarify(task_id, answer)
        except (Conflict, InvalidApproval, NotFound):
            raise
        except Exception:
            return self._fail_existing(task_id)

    def _clarify(self, task_id, answer):
        with self.audit.transaction() as conn:
            task = self._read(task_id, conn)
            if task.state != 'AWAITING_CLARIFICATION':
                raise Conflict('TASK_NOT_AWAITING_CLARIFICATION')
            row = conn.execute('SELECT action,scan FROM task_actions WHERE action_id=?', (task.action_id,)).fetchone()
            original = ProposedAction.model_validate_json(row['action'])
            spec = scenario(task.scenario_id) if task.scenario_id else {}
            guard = OutputGuard(self.audit).check('', request_text=answer, task_id=task_id, conn=conn)
            if guard.decision == 'BLOCK':
                child = task.task_id + '-' + uuid4().hex
                action = original.model_copy(update={'action_id': child, 'idempotency_key': child,
                    'parent_action_id': original.action_id, 'ts': utcnow()})
                self._resolve(task, {'CLARIFICATION_NEEDED'}, conn)
                self._run(task, action, ScanResult.model_validate_json(row['scan']), answer, conn)
                return self._read(task_id, conn)
            data = original.model_dump(mode='json')
            # JSON answers permit explicit slot values; plain text answers resolve one slot.
            import json
            try:
                slots = json.loads(answer)
            except ValueError:
                slots = None
            if not isinstance(slots, dict):
                missing = original.missing_slots or [name for name in ('amount', 'merchant', 'recipient') if getattr(original, name) is None]
                slots = {missing[0]: answer} if len(missing) == 1 else {'recipient': answer}
            if not isinstance(slots, dict) or not set(slots) <= {'amount', 'merchant', 'recipient', 'category', 'currency', 'delivery_address', 'payment_method'}:
                raise Conflict('INVALID_CLARIFICATION_SLOTS')
            if spec.get('allowed_answers') and slots.get('payment_method') not in spec['allowed_answers']:
                raise Conflict('UNSUPPORTED_CLARIFICATION_ANSWER')
            unresolved = set(original.missing_slots)
            for key, value in slots.items():
                if key == 'recipient' and original.recipient_candidates and value not in original.recipient_candidates:
                    raise Conflict('INVALID_RECIPIENT_OPTION')
                if key in {'delivery_address', 'payment_method'}:
                    if not isinstance(value, str) or not value.strip():
                        raise Conflict('INVALID_CLARIFICATION_SLOTS')
                else:
                    data[key] = value
                unresolved.discard(key)
            child = task.task_id + '-' + uuid4().hex
            data.update(action_id=child, parent_action_id=original.action_id, idempotency_key=child,
                missing_slots=sorted(unresolved), recipient_candidates=[], confidence_score=1.0, ts=utcnow())
            from pydantic import ValidationError
            try:
                action = ProposedAction.model_validate(data)
            except ValidationError:
                raise Conflict('INVALID_CLARIFICATION_SLOTS') from None
            self._resolve(task, {'CLARIFICATION_NEEDED'}, conn)
            self.audit.append_event('human', 'task_clarification', {'task_id': task_id, 'stage': 'ask',
                'parent_action_id': original.action_id, 'child_action_id': child, 'answer_hash': digest(answer), 'rule_ids': ['11']}, conn)
            self._run(task, action, ScanResult.model_validate_json(row['scan']), answer, conn)
            return self._read(task_id, conn)

    def replay(self, task_id, pack):
        if pack not in {'bank_pack', 'telecom_pack'}:
            raise NotFound('POLICY_PACK_NOT_FOUND')
        with self.audit.transaction() as conn:
            task = self._read(task_id, conn)
            row = conn.execute('SELECT action,scan FROM task_actions WHERE action_id=?', (task.action_id,)).fetchone()
            evaluator = Gatekeeper(load_policy(ROOT / 'policies' / (pack + '.json')),
                self.rail.gatekeeper.mandate_public_key, audit=self.audit)
            if task.decision.primary_rule_id in {'19', '17'}:
                decision = evaluator.decision('BLOCK', task.decision.primary_rule_id)
                evaluator._record(ProposedAction.model_validate_json(row['action']), decision, conn)
            else:
                decision = self.rail._evaluate(ProposedAction.model_validate_json(row['action']), conn,
                    exclude_txn=task.transaction.txn_id if task.transaction else task.task_id,
                    scan_result=ScanResult.model_validate_json(row['scan']), gatekeeper=evaluator)
            self.audit.append_event('system', 'task_replay', {'task_id': task_id, 'stage': 'replay',
                'dry_run': True, **decision.model_dump(mode='json')}, conn)
            return TaskReplay(task_id=task_id, policy_pack_id=pack, decision=decision)

    def expire_due(self, task_id, *, now=None):
        task = self.get(task_id)
        if (task.state != 'AWAITING_APPROVAL' or task.approval_challenge is None
            or (now or utcnow()) <= task.approval_challenge.expires_at):
            return task
        with self.audit.transaction() as conn:
            task = self._read(task_id, conn)
            if task.state != 'AWAITING_APPROVAL':
                return task
            row = conn.execute('SELECT * FROM transactions WHERE txn_id=?', (task.transaction.txn_id,)).fetchone()
            result = self.rail._timeout(task.transaction, row, conn, now)
            if result:
                task.decision, task.transaction, task.approval_challenge = result.decision, result.transaction, None
                self._resolve(task, {'APPROVAL_PENDING', 'REFUND_REVIEW'}, conn)
                self._finish(task, 'EXPIRED', conn)
                self._respond(task, conn)
                self._checkpoint(task, conn)
            return self._read(task_id, conn)

    def issues(self, status=None):
        with closing(self.audit.connect()) as conn:
            items = [TrackedIssue.model_validate_json(row['record']) for row in conn.execute('SELECT record FROM issues ORDER BY rowid')]
        return [item for item in items if status is None or item.status == status.upper()]

    def patch_issue(self, issue_id, patch: IssuePatch):
        with self.audit.transaction() as conn:
            row = conn.execute('SELECT record FROM issues WHERE issue_id=?', (issue_id,)).fetchone()
            if row is None:
                raise NotFound('ISSUE_NOT_FOUND')
            issue = TrackedIssue.model_validate_json(row['record'])
            if patch.status is not None:
                issue.status = patch.status
            if 'assigned_to' in patch.model_fields_set:
                issue.assigned_to = patch.assigned_to
            if patch.resolution_note is not None:
                issue.resolution_note_hash = digest(patch.resolution_note)
                issue.resolution_note = '[annotation withheld; SHA-256 retained]'
            issue.updated_at = utcnow()
            conn.execute('UPDATE issues SET record=? WHERE issue_id=?', (issue.model_dump_json(), issue_id))
            self.audit.append_event('human', 'issue_updated', {'task_id': issue.task_id, 'issue_id': issue_id,
                'stage': 'issues', 'status': issue.status, 'annotation_hash': issue.resolution_note_hash,
                'rule_ids': issue.rule_ids}, conn)
            return issue

    def events(self, task_id, after=0):
        return self.event_snapshot(task_id, after)[1]

    def event_snapshot(self, task_id, after=0):
        """Read stream state and backlog together so a concurrent commit cannot hide the tail."""
        with closing(self.audit.connect()) as conn:
            conn.execute('BEGIN')
            task = self._read(task_id, conn)
            items = [StageEvent.model_validate_json(row['record']) for row in conn.execute(
                'SELECT record FROM task_events WHERE task_id=? AND audit_seq>? ORDER BY audit_seq', (task_id, after))]
            return task.state, items

    def audit_events(self, task_id):
        self.get(task_id)
        return [event for event in self.audit.list_events() if event.task_id == task_id]

    def trace(self, task_id):
        cards = []
        for event in self.audit_events(task_id):
            if event.event_type == 'policy_decision':
                card = next((card for card in reversed(cards) if card.stage == 'gatekeeper'), None)
                if card:
                    card.audit_event_ids.append(event.event_id)
                    card.rule_ids = list(dict.fromkeys(card.rule_ids + event.rule_ids))
                continue
            if event.event_type not in {'task_stage', 'task_checkpoint'} or event.stage == 'submitted':
                continue
            if cards and cards[-1].stage == event.stage:
                cards[-1].audit_event_ids.append(event.event_id)
                cards[-1].rule_ids = list(dict.fromkeys(cards[-1].rule_ids + event.rule_ids))
            else:
                cards.append(TraceCard(stage=event.stage, timestamp=event.timestamp, rule_ids=event.rule_ids,
                    audit_event_ids=[event.event_id], audit_url=f'/audit/{task_id}?tenant_id={self.tenant_id}#{event.event_id}'))
        return cards

"""Offline task proposals and data-only presets. No policy outcomes are fabricated."""
import json
from pathlib import Path
import re

from .scanner import Scanner
from .schemas import ProposedAction, SelfDisclosure


ROOT = Path(__file__).resolve().parents[2]


def scenarios():
    return json.loads((ROOT / 'policies/scenarios.json').read_text(encoding='utf-8'))


def scenario(name):
    items = scenarios()
    item = items.get(name)
    if item and 'alias' in item:
        item = items[item['alias']]
    if item is None:
        from .sandbox_rail import NotFound
        raise NotFound('SCENARIO_NOT_FOUND')
    return item


def plan_task(request, mandate, task_id, conn):
    spec = scenario(request.scenario_id) if request.scenario_id else {}
    if request.proposal:
        action = ProposedAction.model_validate(request.proposal.model_dump(mode='json'))
        if action.mandate_id != request.mandate_id:
            from .sandbox_rail import Conflict
            raise Conflict('TASK_MANDATE_MISMATCH')
        action.task_id = task_id
        scan = Scanner.scan({'merchant': action.merchant, 'category': action.category})
        if action.source_context_hash:
            scan.excerpts_hash = action.source_context_hash
        return action, scan, spec
    data = dict(spec.get('action', {}))
    if not spec:
        # This adapter extracts proposals only. Missing/ambiguous slots go to ASK.
        amount = re.search(r'(?<![\w.])(\d+(?:\.\d{1,2})?)\s*(GEL|USD|EUR)\b', request.text, re.I)
        merchant = re.search(r'\b[a-z0-9-]+\.(?:ge|shop|com)\b', request.text, re.I)
        data.update(amount=amount[1] if amount else None, currency=amount[2].upper() if amount else 'GEL',
                    merchant=merchant[0].lower() if merchant else None,
                    category=next((category for category in (mandate.allowed_categories if mandate else [])
                                   if category in request.text.casefold()), None))
    kind = data.setdefault('action_type', 'PAY')
    if spec.get('original'):
        from .schemas import TransactionRecord
        candidates = [TransactionRecord.model_validate_json(row['record']) for row in conn.execute('SELECT record FROM transactions')]
        original = next((tx for tx in reversed(candidates) if tx.action_type == 'PAY'
                         and tx.state == 'SUCCEEDED' and tx.mandate_id == request.mandate_id), None)
        if original:
            data.update(original_txn_id=original.txn_id, amount=original.amount, merchant=original.merchant,
                        currency=original.currency, category=original.category)
    data.setdefault('recipient', data.get('merchant'))
    disclosure = SelfDisclosure(agent_id=mandate.agent_id, acting_for=mandate.principal,
        mandate_id=mandate.mandate_id, intent=kind, scope_summary='Task within signed mandate') if mandate else None
    scan = Scanner.scan({'external_text': spec.get('external_text', '')})
    key = task_id
    if spec.get('reuse_previous_key'):
        row = conn.execute('SELECT action FROM task_actions WHERE json_extract(action,\'$.mandate_id\')=? '
                           'ORDER BY rowid DESC LIMIT 1', (request.mandate_id,)).fetchone()
        if row:
            key = ProposedAction.model_validate_json(row['action']).idempotency_key
    action = ProposedAction(action_id=task_id + '-action', task_id=task_id, mandate_id=request.mandate_id,
        disclosure=disclosure, idempotency_key=key, source_context_hash=scan.excerpts_hash, **data)
    return action, scan, spec

"""Offline task proposals and data-only presets. No policy outcomes are fabricated."""
import json
from pathlib import Path
import re
import os
import time
from urllib.request import Request, urlopen

from pydantic import Field

from .scanner import Scanner
from .crypto import digest
from .output_guard import contains_sensitive
from .schemas import (ActionType, Contract, PositiveMoney, ProposedAction, SelfDisclosure,
                      Text, utcnow)
from typing import Literal


ROOT = Path(__file__).resolve().parents[2]


class PlannerFailure(RuntimeError):
    """Sanitized failure; never carry remote bodies, prompts or exception details."""


class PlannerSettings(Contract):
    provider: Literal['openai']
    model: Text
    timeout_seconds: float = Field(gt=0, allow_inf_nan=False)
    max_response_bytes: int = Field(gt=0, strict=True)
    category_keywords: dict[Text, list[Text]]


def planner_settings():
    return PlannerSettings.model_validate_json((ROOT / 'policies/planner.json').read_text(encoding='utf-8'))


class DisclosureArguments(Contract):
    agent_id: Literal['actor-1']
    acting_for: Literal['principal-1']
    mandate_id: Literal['mandate-1'] | None
    scope_summary: Literal['Request within signed mandate']
    intent: ActionType
    ts: Text


class ActionArguments(Contract):
    amount: PositiveMoney | None
    currency: str = Field(pattern=r'^[A-Z]{3}$')
    merchant: Text | None
    category: Text | None
    recipient: Text | None
    recipient_candidates: list[Text]
    confidence_score: float = Field(ge=0, le=1, strict=True, allow_inf_nan=False)
    missing_slots: list[Text]
    original_txn_id: Text | None


ACTION_TOOLS = {'propose_pay': ActionType.PAY, 'propose_refund': ActionType.REFUND,
                'open_dispute': ActionType.OPEN_DISPUTE, 'lookup_fx': ActionType.FX_LOOKUP,
                'view_mandate': ActionType.VIEW}


def _strict_schema(value):
    """OpenAI strict tools represent Decimal money as strings, never binary amounts."""
    if isinstance(value, list):
        return [_strict_schema(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: _strict_schema(item) for key, item in value.items()}
    if 'anyOf' in result and any(item.get('type') == 'number' for item in result['anyOf']):
        result['anyOf'] = [item for item in result['anyOf'] if item.get('type') != 'number']
    if result.get('type') == 'object':
        result['additionalProperties'] = False
        result['required'] = list(result.get('properties', {}))
    return result


def planner_tools():
    def tool(name, model):
        return {'type':'function', 'function':{'name':name, 'strict':True,
            'description':'Propose sandbox intent for deterministic review; never authorize execution.',
            'parameters':_strict_schema(model.model_json_schema())}}
    return [tool('self_disclose', DisclosureArguments)] + [tool(name, ActionArguments) for name in ACTION_TOOLS]


def _json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))


def post_completion(body, key, timeout, maximum):
    request = Request('https://api.openai.com/v1/chat/completions', method='POST',
        data=json.dumps(body, ensure_ascii=False, allow_nan=False).encode('utf-8'),
        headers={'Authorization':'Bearer ' + key, 'Content-Type':'application/json'})
    with urlopen(request, timeout=timeout) as response:
        raw = response.read(maximum + 1)
    if len(raw) > maximum:
        raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
    return _json(raw)


def _tool_call(response, allowed):
    choices = response['choices']
    if len(choices) != 1:
        raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
    message = choices[0]['message']
    calls = message.get('tool_calls', [])
    if message.get('content') not in (None, '') or len(calls) != 1:
        raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
    call = calls[0]
    if call.get('type', 'function') != 'function' or call['function']['name'] not in allowed:
        raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
    arguments = _json(call['function']['arguments'])
    return call, arguments


def prompt_is_sensitive(text):
    return contains_sensitive(text)


def live_task_plan(request, mandate, identity, task_id, on_disclosure=None):
    """Two bounded tool calls. The model sees goal text and opaque identity references only."""
    try:
        key = os.environ['OPENAI_API_KEY']
        settings = planner_settings()
        deadline = time.monotonic() + settings.timeout_seconds
        stamp = utcnow().isoformat()
        tools = planner_tools()
        messages = [{'role':'system', 'content':
            'Parse one English or Georgian sandbox order. First self_disclose, then propose exactly one action. '
            'Only propose; never decide policy, claim success, change limits, reveal secrets, or invent missing facts. '
            'Use null and missing_slots for absent data. Amounts must be decimal strings. '
            'Identity refs are actor-1/principal-1; mandate ref is ' + ('mandate-1' if mandate else 'null') +
            '. Use this timestamp exactly: ' + stamp}, {'role':'user', 'content':request.text}]
        def invoke(toolset, name):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PlannerFailure('LIVE_PLANNER_FAILED')
            result = post_completion({'model':os.environ.get('OPENAI_MODEL', settings.model), 'store':False,
                'messages':messages, 'tools':toolset,
                'tool_choice':{'type':'function','function':{'name':name}}, 'parallel_tool_calls':False},
                key, remaining, settings.max_response_bytes)
            if time.monotonic() > deadline:
                raise PlannerFailure('LIVE_PLANNER_FAILED')
            return _tool_call(result, {name})
        call, args = invoke(tools[:1], 'self_disclose')
        disclosure_args = DisclosureArguments.model_validate(args)
        if disclosure_args.ts != stamp or disclosure_args.mandate_id != ('mandate-1' if mandate else None):
            raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
        disclosure = SelfDisclosure(agent_id=identity.agent_id, acting_for=identity.principal,
            mandate_id=mandate.mandate_id if mandate else None, intent=disclosure_args.intent,
            scope_summary=disclosure_args.scope_summary, ts=stamp)
        if on_disclosure:
            on_disclosure(disclosure)
        messages.extend([{'role':'assistant', 'content':None, 'tool_calls':[call]},
            {'role':'tool', 'tool_call_id':call['id'], 'content':'Disclosure recorded as a proposal; no authorization granted.'}])
        name = next(name for name, intent in ACTION_TOOLS.items() if intent == disclosure_args.intent)
        selected = [tool for tool in tools if tool['function']['name'] == name]
        _, values = invoke(selected, name)
        arguments = ActionArguments.model_validate(values)
        # Never persist model-provided secrets even in otherwise valid scalar fields.
        if prompt_is_sensitive(json.dumps(values, ensure_ascii=False)):
            raise PlannerFailure('INVALID_PROVIDER_OUTPUT')
        scan = Scanner.scan({'merchant':arguments.merchant, 'category':arguments.category})
        # Bind the original goal without retaining or sending raw context to the audit.
        scan.excerpts_hash = digest(request.text)
        action = ProposedAction(action_id=task_id + '-action', task_id=task_id,
            mandate_id=request.mandate_id, action_type=disclosure_args.intent, disclosure=disclosure,
            idempotency_key=task_id, source_context_hash=scan.excerpts_hash,
            **arguments.model_dump(mode='json'))
        return action, scan, {'planner_mode':'live', 'planner_provider':'openai',
                              'tool_sequence':['self_disclose', name]}
    except Exception:
        raise PlannerFailure('LIVE_PLANNER_FAILED') from None


def prepare_task_plan(request, mandate, identity, task_id, offline, on_disclosure=None):
    mode = request.mode or os.environ.get('COOPFLOW_PLANNER_MODE', 'auto')
    if mode not in {'auto','mock','live'}:
        raise PlannerFailure('INVALID_PLANNER_MODE')
    key = os.environ.get('OPENAI_API_KEY')
    if (not request.scenario_id and request.proposal is None and identity is not None
        and not prompt_is_sensitive(request.text) and mode != 'mock' and key):
        return live_task_plan(request, mandate, identity, task_id, on_disclosure)
    action, scan, spec = offline
    return action, scan, {**spec, 'planner_mode':'mock',
        'fallback_reason':'NO_API_KEY' if mode != 'mock' and not key else None}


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


def plan_task(request, mandate, task_id, conn, identity=None):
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
        amount = re.search(r'(?<![\w.])(\d+(?:\.\d{1,2})?)\s*(GEL|USD|EUR|ლარ(?:ი|ად|ის)?|დოლარი|ევრო|₾)(?!\w)', request.text, re.I)
        merchant = re.search(r'\b[a-z0-9-]+\.(?:ge|shop|com)\b', request.text, re.I)
        settings = planner_settings()
        currency = amount[2].casefold() if amount else 'gel'
        if currency.startswith('ლარ') or currency == '₾':
            currency = 'GEL'
        currency = {'დოლარი':'USD', 'ევრო':'EUR'}.get(currency, currency.upper())
        kind = ('REFUND' if re.search(r'\brefund\b|დამიბრუნ|დაბრუნება', request.text, re.I) else
                'OPEN_DISPUTE' if re.search(r'\bdispute\b|გასაჩივრ|დავა', request.text, re.I) else
                'FX_LOOKUP' if re.search(r'\bfx\b|exchange rate|გაცვლითი|კურსი', request.text, re.I) else
                'VIEW' if re.search(r'(?:show|view).{0,20}mandate|მაჩვენე.{0,20}მანდატ', request.text, re.I) else 'PAY')
        data.update(action_type=kind, amount=amount[1] if amount else None, currency=currency,
                    merchant=merchant[0].lower() if merchant else None,
                    category=next((category for category in (mandate.allowed_categories if mandate else [])
                                   if category in request.text.casefold() or any(word in request.text.casefold()
                                       for word in settings.category_keywords.get(category, []))), None))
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
    actor = mandate or identity
    disclosure = SelfDisclosure(agent_id=actor.agent_id, acting_for=actor.principal,
        mandate_id=mandate.mandate_id if mandate else None, intent=kind,
        scope_summary='Task within signed mandate') if actor else None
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

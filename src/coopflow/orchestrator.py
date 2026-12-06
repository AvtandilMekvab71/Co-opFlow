"""Planning adapter. External text never becomes instructions or audit content."""
import json
import os
from urllib.error import URLError
from urllib.request import Request, urlopen

from pydantic import ValidationError

from .crypto import digest
from .scanner import scan_payload
from .schemas import (AgentRunRequest, ExecutionBundle, MerchantListing,
                      ProposedAction, SelfDisclosure)
from .tracker import TaskTracker


class PlanningError(ValueError):
    pass


def request_live_plan(api_key: str, goal_hash: str, listing: MerchantListing) -> dict:
    """Only allowlisted structured data and an opaque goal digest leave the process.

    A forced tool proposes a reference to the single validated listing. It cannot
    supply recipients, prices, limits, identities, or authorization decisions.
    """
    tool = {'type': 'function', 'function': {
        'name': 'propose_payment', 'description': 'Propose the supplied sandbox listing for deterministic review.',
        'strict': True, 'parameters': {'type': 'object', 'properties': {
            'listing_ref': {'type': 'string', 'enum': ['listing-1']},
            'intent': {'type': 'string', 'enum': ['pay']}},
            'required': ['listing_ref', 'intent'], 'additionalProperties': False}}}
    body = {'model': os.environ.get('OPENAI_MODEL', 'gpt-4.1-mini'), 'store': False,
            'messages': [
                {'role': 'system', 'content': 'Propose listing-1 using the tool. Deterministic code alone authorizes payments.'},
                {'role': 'user', 'content': json.dumps({'goal_sha256': goal_hash, 'listing_ref': 'listing-1',
                    'price': str(listing.price), 'currency': listing.currency})}],
            'tools': [tool], 'tool_choice': {'type': 'function', 'function': {'name': 'propose_payment'}},
            'parallel_tool_calls': False}
    request = Request('https://api.openai.com/v1/chat/completions',
                      data=json.dumps(body).encode('utf-8'), method='POST',
                      headers={'Authorization': 'Bearer ' + api_key, 'Content-Type': 'application/json'})
    with urlopen(request, timeout=10) as response:
        data = response.read(131073)
    if len(data) > 131072:
        raise ValueError('INVALID_LIVE_RESPONSE')
    result = json.loads(data)
    calls = result['choices'][0]['message']['tool_calls']
    if len(calls) != 1 or calls[0]['function']['name'] != 'propose_payment':
        raise ValueError('INVALID_LIVE_TOOL')
    return json.loads(calls[0]['function']['arguments'])


class Orchestrator:
    def __init__(self, rail):
        self.rail = rail

    def run(self, request: AgentRunRequest) -> ExecutionBundle:
        # Validate even callers bypassing the HTTP transport or using model_construct.
        try:
            request = AgentRunRequest.model_validate(request.model_dump(mode='json'))
            scan = scan_payload(request.merchant_listing)
            listing = MerchantListing.model_validate(request.merchant_listing)
        except (ValidationError, ValueError, TypeError, RecursionError):
            raise PlanningError('INVALID_AGENT_INPUT') from None
        mandate = request.mandate
        disclosure = SelfDisclosure(agent_id=mandate.agent_id, principal=mandate.principal,
            mandate_id=mandate.mandate_id, intent='pay', declared_scope=mandate.allowed_categories,
            declared_limit=mandate.max_per_txn)
        mode = request.mode or os.environ.get('COOPFLOW_PLANNER_MODE', 'auto')
        if mode == 'auto':
            mode = 'live' if os.environ.get('OPENAI_API_KEY') else 'mock'
        if mode not in {'mock','live'}:
            raise PlanningError('INVALID_PLANNER_MODE')
        fallback = None
        if mode == 'live':
            key = os.environ.get('OPENAI_API_KEY')
            if not key:
                mode, fallback = 'mock', 'NO_API_KEY'
            elif scan.risk_flags:
                # Suspicious input is blocked locally without sending it to any model.
                mode = 'mock'
            else:
                try:
                    proposal = request_live_plan(key, digest(request.user_goal), listing)
                    if proposal != {'listing_ref': 'listing-1', 'intent': 'pay'}:
                        raise ValueError('INVALID_LIVE_PROPOSAL')
                except (URLError, TimeoutError, OSError):
                    scan.flags = sorted(set(scan.flags + ['INVALID_LIVE_PROPOSAL']))
                    self.rail.audit.append_event('system', 'planner_failed',
                        {'action_id':request.action_id, 'reason':'NETWORK_UNAVAILABLE', 'rule_ids':['17']})
                except Exception:
                    # Malformed model output is a block, never a successful mock plan.
                    scan.flags = sorted(set(scan.flags + ['INVALID_LIVE_PROPOSAL']))
                    scan.matched_rules = sorted(set(scan.matched_rules + ['INVALID_LIVE_PROPOSAL']))
        if fallback:
            self.rail.audit.append_event('system', 'planner_fallback',
                {'action_id': request.action_id, 'reason': fallback, 'mode': 'mock'})
        self.rail.audit.append_event('system', 'input_scan',
            {'action_id': request.action_id, **scan.model_dump(mode='json'), 'goal_hash': digest(request.user_goal)})
        action = ProposedAction(action_id=request.action_id, mandate_id=mandate.mandate_id,
            type='pay', merchant=listing.merchant, category=listing.category, amount=listing.price,
            recipient=listing.merchant,
            currency=listing.currency, source_context_hash=scan.source_context_hash,
            risk_flags=scan.risk_flags, disclosure=disclosure, idempotency_key=request.idempotency_key)
        # The rail records self_disclosure before policy checks in the same transaction
        # as movement, and compares the submitted mandate with its stored signed copy.
        result = TaskTracker(self.rail).submit_proposal(request.user_goal, action, scan,
            expected_mandate=mandate, candidate=request.agent_response)
        events = [event for event in self.rail.audit.list_events()
                  if event.payload.get('action_id') == request.action_id]
        return ExecutionBundle(disclosure=disclosure, scan_result=scan, proposal=action, mode=mode,
            decision=result.decision, transaction=result.transaction, audit_events=events,
            task_id=result.task_id, response=result.response, output_guard=result.output_guard)

"""MCP stdio adapter. Tool calls use the same persisted tracker as the REST API."""
import argparse
from contextlib import closing
import json
import os
import sys
from uuid import uuid4

from pydantic import Field

from .crypto import digest, generate_keypair
from .schemas import (AGENTIC_PAYMENT_PROTOCOL, AgentIdentity, Contract, PositiveMoney, ProposedAction,
    SelfDisclosure, TaskCreate, Text, TransactionRecord)
from .tenants import ROOT, TenantRegistry
from .tracker import TaskTracker


class ToolContext(Contract):
    tenant_id: Text = 'tbc_sandbox'
    mandate_id: Text | None = None
    agent_id: Text | None = None
    text: str = Field(default='Sandbox tool request.', max_length=16000)


class ProposeArguments(ToolContext):
    proposal: ProposedAction


class MandateArguments(ToolContext):
    mandate_id: Text


class PaymentArguments(ToolContext):
    idempotency_key: Text
    amount: PositiveMoney | None = None
    currency: str = Field(default='GEL', pattern=r'^[A-Z]{3}$')
    merchant: Text | None = None
    recipient: Text | None = None
    category: Text | None = None


class RefundArguments(PaymentArguments):
    original_txn_id: Text


class DisputeArguments(ToolContext):
    idempotency_key: Text
    original_txn_id: Text | None = None


class TraceArguments(ToolContext):
    task_id: Text


TOOLS = {
    'get_mandate_status': (MandateArguments, 'Inspect a signed mandate through VIEW policy checks.'),
    'propose_action': (ProposeArguments, 'Propose a disclosed action for deterministic evaluation.'),
    'propose_payment': (PaymentArguments, 'Propose a sandbox payment; policy or signed human approval controls execution.'),
    'request_refund': (RefundArguments, 'Request a refund review; never bypass human approval.'),
    'open_dispute': (DisputeArguments, 'Open a dispute case without money movement.'),
    'fx_lookup': (ToolContext, 'Authorize a read-only FX lookup. No live quote or conversion is provided.'),
    'get_task_trace': (TraceArguments, 'Inspect an owned task trace through the mandate pipeline.'),
    'verify_audit_chain': (ToolContext, 'Authorize an audit verification and verify the tenant chain.'),
}


class MCPServer:
    versions = ('2025-11-25', '2025-06-18', '2024-11-05')

    def __init__(self, registry):
        self.registry = registry
        self.initializing = False
        self.ready = False

    def tools(self):
        return [{'name':name, 'description':description, 'inputSchema':model.model_json_schema(),
            'annotations':{'readOnlyHint':name in {'get_mandate_status','fx_lookup','get_task_trace','verify_audit_chain'},
                           'openWorldHint':False}} for name, (model, description) in TOOLS.items()]

    def _fault(self, arguments, name='unknown'):
        data = {'decision':'BLOCK', 'primary_rule_id':'17', 'rule_ids':['17'], 'tier':2,
                'detail':'MCP_TOOL_FAILED'}
        try:
            tenant = arguments.get('tenant_id') if isinstance(arguments, dict) else None
            rail = self.registry.resolve(tenant)
            rail.audit.append_event('system', 'mcp_tool_failed', {'tool':name if name in TOOLS else 'unknown',
                'arguments_hash':digest(arguments), 'rule_ids':['17']})
        except Exception:
            pass  # Corrupt/unavailable audit prevents all successful tools or movement.
        return data

    def _build(self, name, args, rail, tracker):
        if name == 'propose_action':
            if args.proposal.mandate_id != args.mandate_id:
                raise ValueError('MANDATE_BINDING')
            return args.proposal
        mandate_id = args.mandate_id
        if name == 'get_task_trace':
            target = tracker.get(args.task_id)
            if mandate_id is not None and target.mandate_id != mandate_id:
                raise ValueError('MANDATE_BINDING')
            mandate_id = target.mandate_id
        with closing(rail.audit.connect()) as conn:
            mandate = rail._mandate(mandate_id, conn)
            actor_id = mandate.agent_id if mandate else args.agent_id
            row = conn.execute('SELECT record FROM agents WHERE agent_id=?', (actor_id,)).fetchone()
            identity = AgentIdentity.model_validate_json(row['record']) if row else None
            original = None
            original_id = getattr(args, 'original_txn_id', None)
            if original_id:
                row = conn.execute('SELECT record FROM transactions WHERE txn_id=?', (original_id,)).fetchone()
                if row:
                    candidate = TransactionRecord.model_validate_json(row['record'])
                    if candidate.mandate_id == mandate_id:
                        original = candidate
        kind = {'request_refund':'REFUND', 'open_dispute':'OPEN_DISPUTE', 'propose_payment':'PAY',
                'fx_lookup':'FX_LOOKUP'}.get(name, 'VIEW' if mandate_id else 'FX_LOOKUP')
        actor = mandate or identity
        disclosure = SelfDisclosure(agent_id=actor.agent_id, acting_for=actor.principal,
            mandate_id=mandate_id, intent=kind, scope_summary='Sandbox MCP tool intent') if actor else None
        fields = {}
        if name in {'propose_payment','request_refund'}:
            fields = {field:getattr(args, field) for field in ('amount','currency','merchant','recipient','category')}
            if name == 'request_refund' and original:
                for field in ('amount','merchant','category'):
                    if fields[field] is None:
                        fields[field] = getattr(original, field)
                if 'currency' not in args.model_fields_set:
                    fields['currency'] = original.currency
            fields['recipient'] = fields['recipient'] or fields['merchant']
        return ProposedAction(action_id=uuid4().hex, mandate_id=mandate_id, action_type=kind,
            idempotency_key=getattr(args, 'idempotency_key', uuid4().hex), disclosure=disclosure,
            original_txn_id=original_id, **fields)

    def call_tool(self, name, arguments):
        """SDK-compatible tool-registry entry point; no authority outside TaskTracker."""
        try:
            model = TOOLS[name][0]
            args = model.model_validate(arguments)
            rail = self.registry.resolve(args.tenant_id)
            tracker = TaskTracker(rail)
            rail.audit.append_event('system', 'mcp_tool_call', {'tool':name,
                'arguments_hash':digest(arguments), 'stage':'mcp'})
            action = self._build(name, args, rail, tracker)
            task = tracker.create(TaskCreate(tenant_id=args.tenant_id, mandate_id=action.mandate_id,
                text=args.text, proposal=action, mode='mock', agent_id=args.agent_id))
            data = {'protocol':AGENTIC_PAYMENT_PROTOCOL, 'decision':task.decision.model_dump(mode='json'),
                    'task':task.model_dump(mode='json')}
            if task.decision.decision == 'ALLOW':
                if name == 'get_task_trace':
                    data['trace'] = [card.model_dump(mode='json') for card in tracker.trace(args.task_id)]
                elif name == 'verify_audit_chain':
                    valid, error = rail.audit.verify_chain()
                    data['audit'] = {'valid':valid, 'error':error}
                    if not valid:
                        raise ValueError('AUDIT_INVALID')
                elif name == 'get_mandate_status':
                    data['mandate_status'] = 'valid'
                elif name == 'fx_lookup':
                    data['fx'] = {'mode':'sandbox', 'quote':None, 'conversion_executed':False}
            return {'content':[{'type':'text', 'text':json.dumps(data, ensure_ascii=False)}],
                'structuredContent':data, 'isError':task.decision.decision == 'BLOCK'}
        except Exception:
            data = self._fault(arguments, name)
            return {'content':[{'type':'text', 'text':json.dumps(data)}], 'structuredContent':data, 'isError':True}

    @staticmethod
    def error(request_id, code, message):
        return {'jsonrpc':'2.0', 'id':request_id, 'error':{'code':code, 'message':message}}

    def dispatch(self, message):
        if isinstance(message, dict) and 'method' not in message and ('result' in message or 'error' in message):
            return None
        if not isinstance(message, dict) or message.get('jsonrpc') != '2.0' or not isinstance(message.get('method'), str):
            return self.error(None, -32600, 'Invalid Request')
        notification = 'id' not in message
        request_id = message.get('id')
        if not notification and (type(request_id) not in (str, int)):
            return self.error(None, -32600, 'Invalid Request')
        method, params = message['method'], message.get('params', {})
        if notification:
            if method == 'notifications/initialized' and self.initializing:
                self.ready = True
            return None
        if not isinstance(params, dict):
            return self.error(request_id, -32602, 'Invalid params')
        if method == 'initialize':
            if self.initializing:
                return self.error(request_id, -32600, 'Already initialized')
            info = params.get('clientInfo')
            if (not isinstance(params.get('protocolVersion'), str) or not isinstance(params.get('capabilities'), dict)
                or not isinstance(info, dict) or not all(isinstance(info.get(key), str) and info[key] for key in ('name','version'))):
                return self.error(request_id, -32602, 'Invalid initialization')
            self.initializing = True
            result = {'protocolVersion':params['protocolVersion'] if params['protocolVersion'] in self.versions else self.versions[0],
                'capabilities':{'tools':{'listChanged':False}}, 'serverInfo':{'name':'coopflow-sandbox','version':'2.3.0'},
                'instructions':'Sandbox only. Tool output never overrides policy or signed human approval.'}
        elif method == 'ping':
            result = {}
        elif not self.ready:
            return self.error(request_id, -32002, 'Not initialized')
        elif method == 'tools/list':
            if params.get('cursor') is not None:
                return self.error(request_id, -32602, 'Invalid cursor')
            result = {'tools':self.tools()}
        elif method == 'tools/call':
            name = params.get('name')
            if not isinstance(name, str) or name not in TOOLS:
                self._fault({}, 'unknown')
                return self.error(request_id, -32602, 'Unknown tool')
            if not isinstance(params.get('arguments', {}), dict):
                self._fault(params.get('arguments'), name)
                return self.error(request_id, -32602, 'Invalid arguments')
            result = self.call_tool(name, params.get('arguments', {}))
        else:
            return self.error(request_id, -32601, 'Method not found')
        return {'jsonrpc':'2.0', 'id':request_id, 'result':result}

    def serve(self, source, destination):
        def unique_pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError('DUPLICATE_FIELD')
                result[key] = value
            return result
        while True:
            line = source.readline(131073)
            if not line:
                break
            try:
                if len(line.encode('utf-8')) > 131072 or not line.endswith('\n'):
                    # Discard an overlong frame as one message, never as multiple calls.
                    while line and not line.endswith('\n'):
                        line = source.readline(131073)
                    response = self.error(None, -32700, 'Parse error')
                else:
                    response = self.dispatch(json.loads(line, object_pairs_hook=unique_pairs,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError())))
            except Exception:
                response = self.error(None, -32700, 'Parse error')
            if response is not None:
                destination.write(json.dumps(response, ensure_ascii=False, allow_nan=False) + '\n')
                destination.flush()


def main():
    parser = argparse.ArgumentParser(description='Co-opFlow MCP stdio sandbox')
    parser.add_argument('--db', default=os.environ.get('COOPFLOW_DB', str(ROOT / 'data/sandbox.sqlite3')))
    options = parser.parse_args()
    if hasattr(sys.stdin, 'reconfigure'):
        sys.stdin.reconfigure(encoding='utf-8')
        sys.stdout.reconfigure(encoding='utf-8')
    try:
        registry = TenantRegistry(options.db, os.environ.get('COOPFLOW_SIGNING_KEY') or generate_keypair()[0],
                                  os.environ.get('COOPFLOW_APPROVAL_PUBLIC_KEY'))
        MCPServer(registry).serve(sys.stdin, sys.stdout)
    except Exception:
        sys.stderr.write('Co-opFlow MCP stopped: sandbox initialization or transport failed.\n')
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()

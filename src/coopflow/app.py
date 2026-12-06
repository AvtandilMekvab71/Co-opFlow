"""Sandbox REST service. Deliberately contains no live bank integrations."""
import os
import asyncio
from contextlib import closing
from pathlib import Path

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from .audit_log import IntegrityError
from .crypto import generate_keypair
from .demo import DemoRunner
from .orchestrator import Orchestrator, PlanningError
from .sandbox_rail import Conflict, InvalidApproval, NotFound, SandboxRail
from .schemas import Approval, AuditEvent, ErrorResponse, ExecutionResult, LifecycleRequest, Mandate, MandateTerms, PolicyDecision, ProposedAction, TransactionRecord
from .schemas import AgentRunRequest, DemoReset, DemoResult, ExecutionBundle, TenantListing, TenantSelection
from .tenants import TenantRegistry
from .tracker import TaskTracker
from .planning import ROOT as POLICY_ROOT, scenarios
from .schemas import (IssuePatch, StageEvent, TaskApproval, TaskClarification, TaskCreate,
    TaskReplay, TraceCard, TrackedIssue, TrackedTask, ExecutionResult)

ROOT = Path(__file__).resolve().parents[2]


class Health(BaseModel):
    status: str
    mode: str
    policy_pack_version: str
    mandate_public_key: str
    approval_public_key: str | None


class AuditVerification(BaseModel):
    valid: bool
    error: str | None


def create_app(db_path=None, *, signing_key=None, approval_public_key=None, policy_path=None) -> FastAPI:
    key = signing_key or os.environ.get('COOPFLOW_SIGNING_KEY') or generate_keypair()[0]
    registry = TenantRegistry(db_path or os.environ.get('COOPFLOW_DB', str(ROOT / 'data/sandbox.sqlite3')),
                              key, approval_public_key or os.environ.get('COOPFLOW_APPROVAL_PUBLIC_KEY'), policy_path)
    rail = registry.resolve(registry.default_id)
    audit = rail.audit
    demos = DemoRunner(registry)
    trackers = {name: TaskTracker(item) for name, item in registry.rails.items()}
    app = FastAPI(title='Co-opFlow Sandbox', version='2.3.0',
                  responses={code: {'model': ErrorResponse} for code in (403, 404, 409, 422, 503)})
    app.state.rail = rail
    app.state.audit = audit
    app.state.tenants = registry
    app.state.demos = demos
    app.state.trackers = trackers

    def resolve_rail(tenant_id: str | None = None):
        return registry.resolve(tenant_id)

    def record_failure(event_type, code, request, rule='17'):
        try:
            selected = registry.resolve(request.query_params.get('tenant_id'))
            task_id = request.path_params.get('task_id')
            if task_id:
                try:
                    selected = find_task(task_id, request.query_params.get('tenant_id')).rail
                except NotFound:
                    task_id = None
            selected.audit.append_event('system', event_type, {'code': code, 'rule_ids': [rule], 'task_id': task_id})
        except Exception:
            pass  # No movement occurs if audit is unavailable; never log raw exceptions.

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc):
        record_failure('request_rejected', 'INVALID_REQUEST', request)
        return JSONResponse(status_code=422, content=ErrorResponse(detail='INVALID_REQUEST').model_dump(mode='json'))

    async def expected_error(request: Request, exc):
        code = str(exc)
        rule = '16' if isinstance(exc, (NotFound, InvalidApproval)) else '18' if code == 'IDEMPOTENCY_PAYLOAD_CONFLICT' else '17'
        record_failure('request_rejected', code, request, rule)
        status = 404 if isinstance(exc, NotFound) else 403 if isinstance(exc, InvalidApproval) else 409
        return JSONResponse(status_code=status, content=ErrorResponse(detail=code, primary_rule_id=rule, rule_ids=[rule]).model_dump(mode='json'))

    for error in (Conflict, NotFound, InvalidApproval):
        app.add_exception_handler(error, expected_error)

    @app.exception_handler(PlanningError)
    async def invalid_plan(request: Request, exc):
        record_failure('request_rejected', 'INVALID_AGENT_INPUT', request)
        return JSONResponse(status_code=422, content=ErrorResponse(detail='INVALID_AGENT_INPUT').model_dump(mode='json'))

    async def fail_closed(request: Request, exc):
        record_failure('internal_error', 'FAIL_CLOSED_INTERNAL_ERROR', request)
        return JSONResponse(status_code=503, content=ErrorResponse(detail='FAIL_CLOSED_INTERNAL_ERROR').model_dump(mode='json'))

    app.add_exception_handler(Exception, fail_closed)
    app.add_exception_handler(IntegrityError, fail_closed)

    @app.get('/health', response_model=Health)
    def health(rail=Depends(resolve_rail)):
        valid, _ = rail.audit.verify_chain()
        return Health(status='ok' if valid else 'audit_corrupt', mode='sandbox', policy_pack_version=rail.gatekeeper.policy.policy_pack_version,
                      mandate_public_key=rail.gatekeeper.mandate_public_key, approval_public_key=rail.approval_public_key)

    @app.post('/mandates', response_model=Mandate, status_code=201)
    def mandates(terms: MandateTerms, rail=Depends(resolve_rail)):
        return rail.create_mandate(terms)

    @app.post('/actions/evaluate', response_model=PolicyDecision)
    def evaluate(action: ProposedAction, rail=Depends(resolve_rail)):
        return rail.evaluate(action)

    @app.post('/actions/execute', response_model=ExecutionResult)
    def execute(action: ProposedAction, rail=Depends(resolve_rail)):
        return rail.execute(action)

    @app.post('/actions/{action_id}/approve', response_model=ExecutionResult)
    def approve(action_id: str, approval: Approval, rail=Depends(resolve_rail)):
        with closing(rail.audit.connect()) as conn:
            linked = conn.execute('SELECT task_id FROM task_actions WHERE action_id=?', (action_id,)).fetchone()
        if linked:
            task = trackers[rail.gatekeeper.policy.tenant_id].approve_full(linked['task_id'], approval)
            return ExecutionResult(decision=task.decision, transaction=task.transaction)
        return rail.approve(action_id, approval)

    @app.post('/transactions/{txn_id}/dispute', response_model=TransactionRecord)
    def dispute(txn_id: str, body: LifecycleRequest, rail=Depends(resolve_rail)):
        return rail.lifecycle(txn_id, 'disputed', body)

    @app.post('/transactions/{txn_id}/refund', response_model=TransactionRecord)
    def refund(txn_id: str, body: LifecycleRequest, rail=Depends(resolve_rail)):
        return rail.lifecycle(txn_id, 'refunded', body)

    @app.get('/audit', response_model=list[AuditEvent])
    def events(rail=Depends(resolve_rail)):
        return rail.audit.list_events()

    @app.get('/audit/verify', response_model=AuditVerification)
    def verify(rail=Depends(resolve_rail)):
        valid, error = rail.audit.verify_chain()
        return AuditVerification(valid=valid, error=error)

    @app.get('/tenants', response_model=TenantListing)
    def tenants():
        return registry.listing()

    @app.post('/tenants/active', response_model=TenantSelection)
    def select_tenant(body: TenantSelection):
        return registry.select(body.tenant_id)

    @app.post('/agent/run', response_model=ExecutionBundle)
    def agent_run(body: AgentRunRequest, rail=Depends(resolve_rail)):
        return Orchestrator(rail).run(body)

    @app.post('/demo/run/{scenario_name}', response_model=DemoResult)
    def demo_run(scenario_name: str, rail=Depends(resolve_rail)):
        return demos.run(scenario_name, rail.gatekeeper.policy.tenant_id)

    @app.post('/demo/reset', response_model=DemoReset)
    def demo_reset():
        return demos.reset()

    def find_task(task_id, tenant_id=None):
        options = [trackers[registry.resolve(tenant_id).gatekeeper.policy.tenant_id]] if tenant_id else trackers.values()
        for tracker in options:
            try:
                tracker.get(task_id)
                return tracker
            except NotFound:
                pass
        raise NotFound('TASK_NOT_FOUND')

    @app.post('/tenants/{tid}/mandates', response_model=Mandate, status_code=201)
    def tenant_mandate(tid: str, terms: MandateTerms):
        return registry.resolve(tid).create_mandate(terms)

    @app.get('/mandates/{mandate_id}', response_model=Mandate)
    def get_mandate(mandate_id: str, rail=Depends(resolve_rail)):
        with closing(rail.audit.connect()) as conn:
            result = rail._mandate(mandate_id, conn)
        if result is None:
            raise NotFound('MANDATE_NOT_FOUND')
        return result

    @app.post('/tasks', response_model=TrackedTask, status_code=201)
    def create_task(body: TaskCreate):
        registry.resolve(body.tenant_id)
        return trackers[body.tenant_id].create(body)

    @app.get('/tasks', response_model=list[TrackedTask])
    def tasks(status: str | None = None, tenant: str | None = None):
        options = [trackers[registry.resolve(tenant).gatekeeper.policy.tenant_id]] if tenant else trackers.values()
        return sorted([task for tracker in options for task in tracker.list(status)], key=lambda task: task.created_at)

    @app.get('/tasks/{task_id}', response_model=TrackedTask)
    def get_task(task_id: str, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).expire_due(task_id)

    @app.get('/tasks/{task_id}/trace', response_model=list[TraceCard])
    def trace(task_id: str, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).trace(task_id)

    @app.get('/tasks/{task_id}/events', response_class=StreamingResponse,
             responses={200: {'description': 'Ordered persisted stage transitions',
                              'content': {'text/event-stream': {'schema': {'type': 'string'}}}}})
    async def task_events(task_id: str, request: Request, tenant_id: str | None = None,
                          after: int = Query(0, ge=0), follow: bool = False,
                          last_event_id: str | None = Header(None)):
        tracker = find_task(task_id, tenant_id)
        if last_event_id is not None:
            try:
                after = max(after, int(last_event_id))
            except ValueError:
                raise Conflict('INVALID_EVENT_CURSOR') from None
        async def stream():
            cursor = after
            while True:
                if follow:
                    await asyncio.to_thread(tracker.expire_due, task_id)
                state, pending = tracker.event_snapshot(task_id, cursor)
                for event in pending:
                    yield f'id: {event.id}\nevent: stage\ndata: {event.model_dump_json()}\n\n'
                    cursor = event.id
                if not follow or state == 'AUDITED' or await request.is_disconnected():
                    break
                yield ': waiting\n\n'
                await asyncio.sleep(0.25)
        return StreamingResponse(stream(), media_type='text/event-stream',
            headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    @app.post('/tasks/{task_id}/approval', response_model=TrackedTask)
    def task_approval(task_id: str, body: TaskApproval, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).approve(task_id, body)

    @app.post('/tasks/{task_id}/clarification', response_model=TrackedTask)
    def clarification(task_id: str, body: TaskClarification, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).clarify(task_id, body.answer)

    @app.post('/tasks/{task_id}/replay', response_model=TaskReplay)
    def replay(task_id: str, pack: str, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).replay(task_id, pack)

    @app.get('/issues', response_model=list[TrackedIssue])
    def issues(status: str | None = None, tenant: str | None = None):
        options = [trackers[registry.resolve(tenant).gatekeeper.policy.tenant_id]] if tenant else trackers.values()
        return [issue for tracker in options for issue in tracker.issues(status)]

    @app.patch('/issues/{issue_id}', response_model=TrackedIssue)
    def patch_issue(issue_id: str, body: IssuePatch, tenant_id: str | None = None):
        options = [trackers[registry.resolve(tenant_id).gatekeeper.policy.tenant_id]] if tenant_id else trackers.values()
        for tracker in options:
            if any(issue.issue_id == issue_id for issue in tracker.issues()):
                return tracker.patch_issue(issue_id, body)
        raise NotFound('ISSUE_NOT_FOUND')

    @app.get('/audit/{task_id}', response_model=list[AuditEvent])
    def task_audit(task_id: str, tenant_id: str | None = None):
        return find_task(task_id, tenant_id).audit_events(task_id)

    @app.get('/policy-packs')
    def policy_packs():
        return [rail.gatekeeper.policy for rail in registry.rails.values()]

    @app.get('/rules')
    def rules():
        import json
        return json.loads((POLICY_ROOT / 'policies/rules_catalogue.json').read_text(encoding='utf-8'))

    @app.get('/scenarios')
    def scenario_presets():
        return scenarios()

    return app


app = create_app()

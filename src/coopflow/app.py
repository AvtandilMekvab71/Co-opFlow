"""Sandbox REST service. Deliberately contains no live bank integrations."""
import os
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .audit_log import IntegrityError
from .crypto import generate_keypair
from .demo import DemoRunner
from .orchestrator import Orchestrator, PlanningError
from .sandbox_rail import Conflict, InvalidApproval, NotFound, SandboxRail
from .schemas import Approval, AuditEvent, ErrorResponse, ExecutionResult, LifecycleRequest, Mandate, MandateTerms, PolicyDecision, ProposedAction, TransactionRecord
from .schemas import AgentRunRequest, DemoReset, DemoResult, ExecutionBundle, TenantListing, TenantSelection
from .tenants import TenantRegistry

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
    app = FastAPI(title='Co-opFlow Sandbox', version='2.1.0',
                  responses={code: {'model': ErrorResponse} for code in (403, 404, 409, 422, 503)})
    app.state.rail = rail
    app.state.audit = audit
    app.state.tenants = registry
    app.state.demos = demos

    def resolve_rail(tenant_id: str | None = None):
        return registry.resolve(tenant_id)

    def record_failure(event_type, code, request, rule='17'):
        try:
            selected = registry.resolve(request.query_params.get('tenant_id'))
            selected.audit.append_event('system', event_type, {'code': code, 'rule_ids': [rule]})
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

    return app


app = create_app()

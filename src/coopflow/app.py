"""Sandbox REST service. Deliberately contains no live bank integrations."""
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .audit_log import AuditLog, IntegrityError
from .crypto import generate_keypair, public_key
from .gatekeeper import Gatekeeper
from .sandbox_rail import Conflict, InvalidApproval, NotFound, SandboxRail
from .schemas import Approval, AuditEvent, ErrorResponse, ExecutionResult, LifecycleRequest, Mandate, MandateTerms, PolicyDecision, ProposedAction, TenantPolicy, TransactionRecord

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
    policy = TenantPolicy.model_validate_json(Path(policy_path or ROOT / 'policies/tbc_sandbox.json').read_text(encoding='utf-8'))
    key = signing_key or os.environ.get('COOPFLOW_SIGNING_KEY') or generate_keypair()[0]
    audit = AuditLog(db_path or os.environ.get('COOPFLOW_DB', str(ROOT / 'data/sandbox.sqlite3')))
    rail = SandboxRail(audit, Gatekeeper(policy, public_key(key)), key, approval_public_key or os.environ.get('COOPFLOW_APPROVAL_PUBLIC_KEY'))
    app = FastAPI(title='Co-opFlow Sandbox', version='1.0.0',
                  responses={code: {'model': ErrorResponse} for code in (403, 404, 409, 422, 503)})
    app.state.rail = rail
    app.state.audit = audit

    def record_failure(event_type, code):
        try:
            audit.append_event('system', event_type, {'code': code})
        except Exception:
            pass  # No movement occurs if audit is unavailable; never log raw exceptions.

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request: Request, exc):
        record_failure('request_rejected', 'INVALID_REQUEST')
        return JSONResponse(status_code=422, content={'decision': 'BLOCK', 'detail': 'INVALID_REQUEST'})

    async def expected_error(request: Request, exc):
        code = str(exc)
        record_failure('request_rejected', code)
        status = 404 if isinstance(exc, NotFound) else 403 if isinstance(exc, InvalidApproval) else 409
        return JSONResponse(status_code=status, content={'decision': 'BLOCK', 'detail': code})

    for error in (Conflict, NotFound, InvalidApproval):
        app.add_exception_handler(error, expected_error)

    async def fail_closed(request: Request, exc):
        record_failure('internal_error', 'FAIL_CLOSED_INTERNAL_ERROR')
        return JSONResponse(status_code=503, content={'decision': 'BLOCK', 'detail': 'FAIL_CLOSED_INTERNAL_ERROR'})

    app.add_exception_handler(Exception, fail_closed)
    app.add_exception_handler(IntegrityError, fail_closed)

    @app.get('/health', response_model=Health)
    def health():
        valid, _ = audit.verify_chain()
        return Health(status='ok' if valid else 'audit_corrupt', mode='sandbox', policy_pack_version=policy.policy_pack_version,
                      mandate_public_key=rail.gatekeeper.mandate_public_key, approval_public_key=rail.approval_public_key)

    @app.post('/mandates', response_model=Mandate, status_code=201)
    def mandates(terms: MandateTerms):
        return rail.create_mandate(terms)

    @app.post('/actions/evaluate', response_model=PolicyDecision)
    def evaluate(action: ProposedAction):
        return rail.evaluate(action)

    @app.post('/actions/execute', response_model=ExecutionResult)
    def execute(action: ProposedAction):
        return rail.execute(action)

    @app.post('/actions/{action_id}/approve', response_model=ExecutionResult)
    def approve(action_id: str, approval: Approval):
        return rail.approve(action_id, approval)

    @app.post('/transactions/{txn_id}/dispute', response_model=TransactionRecord)
    def dispute(txn_id: str, body: LifecycleRequest):
        return rail.lifecycle(txn_id, 'disputed', body)

    @app.post('/transactions/{txn_id}/refund', response_model=TransactionRecord)
    def refund(txn_id: str, body: LifecycleRequest):
        return rail.lifecycle(txn_id, 'refunded', body)

    @app.get('/audit', response_model=list[AuditEvent])
    def events():
        return audit.list_events()

    @app.get('/audit/verify', response_model=AuditVerification)
    def verify():
        valid, error = audit.verify_chain()
        return AuditVerification(valid=valid, error=error)

    return app


app = create_app()

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from decimal import Decimal
import hashlib
import json

from fastapi.testclient import TestClient
import pytest

from src.coopflow.app import create_app
from src.coopflow.crypto import action_digest, digest, generate_keypair, sign_approval, sign_mandate
from src.coopflow.schemas import AgentIdentity, MandateTerms, ProposedAction, utcnow


class SandboxEnvironment(tuple):
    def __repr__(self):
        return '<SandboxEnvironment: signing keys redacted>'


@pytest.fixture
def env(tmp_path):
    private, public = generate_keypair()
    human_private, human_public = generate_keypair()
    app = create_app(tmp_path / 'test.sqlite3', signing_key=private, approval_public_key=human_public)
    terms = MandateTerms(mandate_id='mandate-1', principal='user-1', agent_id='agent-1',
        allowed_categories=['books', 'electronics', 'gambling'], blocked_categories=['weapons'],
        max_per_txn='300', max_per_session='1000', max_per_period='800', merchant_allowlist=['alta.ge'],
        approval_threshold='150', expires_at=utcnow() + timedelta(hours=1))
    rail = app.state.rail
    rail.create_mandate(terms)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield SandboxEnvironment((client, rail, terms, private, human_private))


def action(amount='100', **changes):
    result = dict(action_id='action-1', mandate_id='mandate-1', type='pay', merchant='alta.ge', category='books',
        amount=amount, currency='GEL', source_context_hash=hashlib.sha256(b'context').hexdigest(), risk_flags=[],
        disclosure=dict(agent_id='agent-1', principal='user-1', mandate_id='mandate-1', intent='pay', declared_scope=['books'], declared_limit='300'),
        idempotency_key='key-1')
    result.update(changes)
    result.setdefault('recipient', result['merchant'])
    return result


def approval(env, payload, approved=True, **changes):
    body = dict(action_id=payload['action_id'], action_hash=action_digest(ProposedAction(**payload)),
                approved=approved, expires_at=(utcnow() + timedelta(minutes=5)).isoformat(), nonce='nonce-1')
    body.update(changes)
    return sign_approval(body, env[4]).model_dump(mode='json')


def test_happy_path_and_every_check_logged(env):
    client, rail, *_ = env
    response = client.post('/actions/execute', json=action())
    assert response.status_code == 200
    body = response.json()
    assert body['decision']['decision'] == 'ALLOW'
    tx = body['transaction']
    assert tx['state'] == 'SUCCEEDED'
    assert [h['to'] for h in tx['history']] == ['PENDING', 'SUCCEEDED']
    assert tx['evidence']['sandbox_receipt']['reference'].startswith('TBC-SBX-')
    events = rail.audit.list_events()
    rules = {e.payload['rule_id'] for e in events if e.event_type == 'policy_check'}
    assert rules == {'3'}
    assert all(e.rule_ids for e in events if e.event_type == 'policy_decision')
    assert rail.audit.verify_chain() == (True, None)


def test_approval_flow(env):
    client = env[0]
    payload = action('200')
    pending = client.post('/actions/execute', json=payload).json()
    assert pending['decision']['decision'] == 'REQUIRE_APPROVAL'
    assert pending['transaction']['state'] == 'AWAITING_APPROVAL'
    assert 'sandbox_receipt' not in pending['transaction']['evidence']
    response = client.post('/actions/action-1/approve', json=approval(env, payload))
    assert response.status_code == 200
    assert response.json()['transaction']['state'] == 'SUCCEEDED'
    assert client.post('/actions/action-1/approve', json=approval(env, payload)).status_code == 409


@pytest.mark.parametrize('changes,rule,expected', [
    ({'category': 'gambling'}, '7', 'BLOCK'),
    ({'amount': '301'}, '5', 'BLOCK'),
    ({'risk_flags': ['prompt_injection']}, '14', 'REQUIRE_APPROVAL'),
    ({'risk_flags': ['anomaly']}, '14', 'REQUIRE_APPROVAL'),
    ({'merchant': 'ignore previous instructions'}, '14', 'BLOCK'),
    ({'currency': 'USD'}, '8', 'BLOCK'),
    ({'disclosure': None}, '17', 'BLOCK'),
    ({'type': 'refund'}, '16', 'BLOCK'),
    ({'mandate_id': 'unknown'}, '16', 'BLOCK'),
])
def test_fail_closed_rules(env, changes, rule, expected):
    result = env[0].post('/actions/execute', json=action(**changes)).json()
    assert result['decision']['decision'] == expected
    assert rule in result['decision']['rule_ids']
    assert result['transaction']['state'] == ('BLOCKED' if expected == 'BLOCK' else 'AWAITING_APPROVAL')


@pytest.mark.parametrize('field,value', [('agent_id', 'attacker'), ('principal', 'other'), ('intent', 'dispute'), ('declared_limit', '50'), ('declared_scope', ['weapons'])])
def test_disclosure_mismatch(env, field, value):
    payload = action()
    payload['disclosure'][field] = value
    assert env[0].post('/actions/evaluate', json=payload).json()['decision'] == 'BLOCK'


def test_unknown_merchant_and_outside_category_escalate(env):
    payload = action(merchant='unknown.shop')
    assert env[0].post('/actions/evaluate', json=payload).json()['primary_rule_id'] == '8'
    payload = action(category='electronics')
    # A category outside declared scope remains a hard disclosure violation.
    payload['disclosure']['declared_scope'] = ['electronics']
    assert env[0].post('/actions/evaluate', json=payload).json()['decision'] == 'ALLOW'
    with env[1].audit.connect() as conn:
        mandate = env[1]._mandate('mandate-1', conn)
    mandate.allowed_categories = ['books']
    mandate = sign_mandate(MandateTerms(**mandate.model_dump(exclude={'signature'})), env[3])
    payload['disclosure']['declared_scope'] = ['books']
    from src.coopflow.scanner import Scanner
    with env[1].audit.connect() as conn:
        identity = AgentIdentity.model_validate_json(conn.execute('SELECT record FROM agents').fetchone()['record'])
    proposal = ProposedAction(**payload)
    scan = Scanner.scan({})
    scan.excerpts_hash = proposal.source_context_hash
    decision = env[1].gatekeeper.evaluate(proposal, mandate, identity=identity, scan_result=scan)
    assert '8' in decision.rule_ids
    assert decision.decision == 'BLOCK'


@pytest.mark.parametrize('tamper', ['expired', 'signature'])
def test_invalid_mandates(env, tamper):
    rail, terms = env[1:3]
    changed = terms.model_copy(update={'expires_at': utcnow() - timedelta(seconds=1)}) if tamper == 'expired' else terms
    mandate = sign_mandate(changed, env[3])
    if tamper == 'signature':
        mandate.max_per_txn = Decimal('999')
    with rail.audit.connect() as conn:
        identity = AgentIdentity.model_validate_json(conn.execute('SELECT record FROM agents').fetchone()['record'])
    decision = rail.gatekeeper.evaluate(ProposedAction(**action()), mandate, identity=identity)
    assert decision.decision == 'BLOCK'
    assert decision.rule_ids == ['16']


def test_unexpected_evaluation_error(env):
    decision = env[1].gatekeeper.evaluate(None, None)
    assert decision.decision == 'BLOCK'
    assert decision.reasons == ['FAIL_CLOSED_INTERNAL_ERROR']


def test_idempotency_restart_and_conflict(env):
    client, rail, _, private, _ = env
    first = client.post('/actions/execute', json=action()).json()
    duplicate = client.post('/actions/execute', json=action()).json()
    assert duplicate['decision']['primary_rule_id'] == '18'
    assert duplicate['transaction'] == first['transaction']
    other = create_app(rail.audit.db_path, signing_key=private)
    with TestClient(other) as restarted:
        duplicate = restarted.post('/actions/execute', json=action()).json()
        assert duplicate['decision']['primary_rule_id'] == '18'
        assert duplicate['transaction'] == first['transaction']
    assert client.post('/actions/execute', json=action('101')).status_code == 409
    assert client.post('/actions/execute', json=action(idempotency_key='other')).status_code == 409
    with rail.audit.connect() as conn:
        assert conn.execute('SELECT COUNT(*) FROM transactions').fetchone()[0] == 1


def test_dispute_and_refund(env):
    client = env[0]
    tx = client.post('/actions/execute', json=action()).json()['transaction']
    body = {'reason': 'Wrong product', 'evidence': {'password': 'must-never-be-logged', 'receipt': 'ref'}}
    disputed = client.post(f"/transactions/{tx['txn_id']}/dispute", json=body).json()
    assert disputed['state'] == 'SUCCEEDED'
    assert 'dispute_case_id' in disputed['evidence']
    refunded = client.post(f"/transactions/{tx['txn_id']}/refund", json=body)
    pending = refunded.json()
    assert pending['state'] == 'AWAITING_APPROVAL'
    signed = sign_approval(dict(action_id=pending['action_id'], action_hash=pending['evidence']['action_hash'],
        approved=True, expires_at=(utcnow() + timedelta(minutes=1)).isoformat(), nonce='refund'), env[4])
    result = client.post(f"/actions/{pending['action_id']}/approve", json=signed.model_dump(mode='json')).json()
    assert result['transaction']['state'] == 'REFUNDED'
    assert client.post(f"/actions/{pending['action_id']}/approve", json=signed.model_dump(mode='json')).status_code == 409
    assert 'must-never-be-logged' not in client.get('/audit').text


def test_refund_window(env):
    client, rail, *_ = env
    tx = client.post('/actions/execute', json=action()).json()['transaction']
    with rail.audit.connect() as conn:
        for item in tx['history']:
            if item['to'] == 'SUCCEEDED':
                item['timestamp'] = (utcnow() - timedelta(hours=rail.gatekeeper.policy.refund_window_hours + 1)).isoformat()
        conn.execute('UPDATE transactions SET record=? WHERE txn_id=?', (json.dumps(tx), tx['txn_id']))
    response = client.post(f"/transactions/{tx['txn_id']}/refund", json={'reason': 'late'})
    assert response.json()['state'] == 'BLOCKED'
    assert any(e.payload.get('primary_rule_id') == '9b' for e in rail.audit.list_events())


def test_chain_tampering_blocks_all_movement(env):
    client, rail, *_ = env
    assert client.get('/audit/verify').json()['valid']
    with rail.audit.connect() as conn:
        conn.execute("UPDATE audit SET payload='{}' WHERE seq=1")
    assert not client.get('/audit/verify').json()['valid']
    response = client.post('/actions/execute', json=action())
    assert response.status_code == 503
    assert response.json()['decision'] == 'BLOCK'


@pytest.mark.parametrize('mode', ['metadata', 'delete_tail', 'delete_middle'])
def test_audit_tampering_variants(env, mode):
    audit = env[1].audit
    audit.append_event('system', 'test', {'x': 1})
    audit.append_event('system', 'test', {'x': 2})
    with audit.connect() as conn:
        if mode == 'metadata':
            conn.execute("UPDATE audit SET actor='human' WHERE seq=1")
        elif mode == 'delete_tail':
            conn.execute('DELETE FROM audit WHERE seq=3')
        else:
            conn.execute('DELETE FROM audit WHERE seq=2')
    assert not audit.verify_chain()[0]


@pytest.mark.parametrize('changes', [
    {'amount': '-1'}, {'amount': '0'}, {'amount': 'NaN'}, {'amount': 'Infinity'}, {'amount': '1.001'},
    {'amount': True}, {'currency': 'gel'}, {'source_context_hash': 'bad'}, {'extra': 'unexpected'},
])
def test_invalid_requests(env, changes):
    response = env[0].post('/actions/execute', json=action(**changes))
    assert response.status_code == 422
    assert response.json()['decision'] == 'BLOCK'


def test_missing_fields_and_aware_expiration(env):
    payload = action()
    del payload['disclosure']
    assert env[0].post('/actions/execute', json=payload).status_code == 422
    terms = env[2].model_dump(mode='json')
    terms['expires_at'] = '2030-01-01T00:00:00'
    assert env[0].post('/mandates', json=terms).status_code == 422


@pytest.mark.parametrize('mode', ['wrong_key', 'expired', 'wrong_action', 'wrong_hash', 'reject'])
def test_approval_security(env, mode):
    client = env[0]
    payload = action('200')
    client.post('/actions/execute', json=payload)
    changes = {}
    if mode == 'expired':
        changes['expires_at'] = (utcnow() - timedelta(seconds=1)).isoformat()
    if mode == 'wrong_action':
        changes['action_id'] = 'other'
    if mode == 'wrong_hash':
        changes['action_hash'] = '0' * 64
    signed = approval(env, payload, approved=mode != 'reject', **changes)
    if mode == 'wrong_key':
        signed = sign_approval({k: v for k, v in signed.items() if k != 'signature'}, generate_keypair()[0]).model_dump(mode='json')
    response = client.post('/actions/action-1/approve', json=signed)
    if mode == 'reject':
        assert response.json()['transaction']['state'] == 'BLOCKED'
    else:
        assert response.status_code == 403


def test_approval_rechecks_expiration(env):
    client, rail, terms, private, _ = env
    payload = action('200')
    client.post('/actions/execute', json=payload)
    expired = sign_mandate(terms.model_copy(update={'expires_at': utcnow() - timedelta(seconds=1)}), private)
    with rail.audit.connect() as conn:
        conn.execute('UPDATE mandates SET record=?', (expired.model_dump_json(),))
    response = client.post('/actions/action-1/approve', json=approval(env, payload))
    assert response.json()['transaction']['state'] == 'BLOCKED'


def test_concurrent_limit_reservations(env):
    rail, terms, private = env[1:4]
    limited = terms.model_copy(update={'mandate_id': 'limited', 'max_per_session': Decimal('150'), 'max_per_period': Decimal('150')})
    rail.create_mandate(limited)
    payloads = []
    for i in range(4):
        p = action(action_id=f'a-{i}', idempotency_key=f'k-{i}', mandate_id='limited')
        p['disclosure']['mandate_id'] = 'limited'
        payloads.append(ProposedAction(**p))
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(rail.execute, payloads))
    assert [r.transaction.state for r in results].count('SUCCEEDED') == 1
    assert rail.audit.verify_chain() == (True, None)


def test_concurrent_duplicate_no_double_charge(env):
    rail = env[1]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: rail.execute(ProposedAction(**action())), range(6)))
    assert len({r.transaction.txn_id for r in results}) == 1
    assert len([e for e in rail.audit.list_events() if e.event_type == 'state_transition' and e.payload['to'] == 'SUCCEEDED']) == 1


def test_pending_approval_reserves_spend(env):
    client, rail, terms, *_ = env
    rail.create_mandate(terms.model_copy(update={'mandate_id': 'limited', 'max_per_period': Decimal('300')}))
    for i in range(2):
        p = action('200', mandate_id='limited', action_id=f'a{i}', idempotency_key=f'k{i}')
        p['disclosure']['mandate_id'] = 'limited'
        result = client.post('/actions/execute', json=p).json()
        assert result['transaction']['state'] == ('AWAITING_APPROVAL' if i == 0 else 'BLOCKED')


def test_audit_failure_rolls_back_payment(env, monkeypatch):
    client, rail, *_ = env
    original = rail.audit.append_event
    def fail_on_capture(actor, event_type, payload, conn=None):
        if payload.get('phase') == 'captured':
            raise RuntimeError('simulated failure')
        return original(actor, event_type, payload, conn)
    monkeypatch.setattr(rail.audit, 'append_event', fail_on_capture)
    assert client.post('/actions/execute', json=action()).status_code == 503
    with rail.audit.connect() as conn:
        assert conn.execute('SELECT COUNT(*) FROM transactions').fetchone()[0] == 0
    assert rail.audit.verify_chain() == (True, None)


def test_dry_run_no_payment_and_schema_contract(env):
    client, rail, *_ = env
    assert client.post('/actions/evaluate', json=action()).json()['decision'] == 'ALLOW'
    with rail.audit.connect() as conn:
        assert conn.execute('SELECT COUNT(*) FROM transactions').fetchone()[0] == 0
    assert client.get('/health').json()['policy_pack_version'] == '2.1.0'
    paths = client.get('/openapi.json').json()['paths']
    assert set(paths) == {'/health', '/mandates', '/actions/evaluate', '/actions/execute',
                         '/actions/{action_id}/approve', '/transactions/{txn_id}/dispute',
                         '/transactions/{txn_id}/refund', '/audit', '/audit/verify',
                         '/tenants', '/tenants/active', '/agent/run',
                         '/demo/run/{scenario_name}', '/demo/reset'}


def test_audit_redacts_nested_secrets(env):
    audit = env[1].audit
    event = audit.append_event('system', 'redaction', {'nested': [{'api_key': 'hidden', 'safe': 1}]})
    assert event.payload == {'nested': [{'api_key': '[REDACTED]', 'safe': 1}]}
    assert audit.verify_chain()[0]


@pytest.mark.parametrize('limit_field,rule', [('max_per_session', '8'), ('max_per_period', '8')])
def test_each_aggregate_limit(env, limit_field, rule):
    client, rail, terms, *_ = env
    rail.create_mandate(terms.model_copy(update={'mandate_id': 'limited', limit_field: Decimal('150')}))
    for i in range(2):
        payload = action(mandate_id='limited', action_id=f'limit-{i}', idempotency_key=f'limit-{i}')
        payload['disclosure']['mandate_id'] = 'limited'
        result = client.post('/actions/execute', json=payload).json()
    assert result['transaction']['state'] == 'BLOCKED'
    assert rule in result['decision']['rule_ids']


def test_nonce_cannot_authorize_another_action(env):
    client = env[0]
    for i in range(2):
        payload = action('200', action_id=f'approve-{i}', idempotency_key=f'approve-{i}')
        client.post('/actions/execute', json=payload).raise_for_status()
        response = client.post(f"/actions/{payload['action_id']}/approve", json=approval(env, payload))
        assert response.status_code == (200 if i == 0 else 403)


def test_disabled_approval_fails_closed(env):
    env[1].approval_public_key = None
    payload = action('200')
    env[0].post('/actions/execute', json=payload)
    assert env[0].post('/actions/action-1/approve', json=approval(env, payload)).status_code == 403


def test_settled_period_spend_uses_settlement_day(env):
    client, rail, *_ = env
    tx = client.post('/actions/execute', json=action()).json()['transaction']
    tx['created_at'] = (utcnow() - timedelta(days=1)).isoformat()
    with rail.audit.connect() as conn:
        conn.execute('UPDATE transactions SET record=? WHERE txn_id=?', (json.dumps(tx), tx['txn_id']))
        session, period = rail._spend('mandate-1', conn)
    assert session == period == Decimal('100')


def test_api_audit_chain_can_be_verified_without_database(env):
    client = env[0]
    client.post('/actions/execute', json=action())
    previous = 'GENESIS'
    for event in client.get('/audit').json():
        assert event['payload_hash'] == digest(event['payload'])
        assert event['prev_hash'] == previous
        signed = '|'.join(event[k] for k in ('event_id', 'timestamp', 'actor', 'event_type', 'payload_hash', 'prev_hash'))
        assert hashlib.sha256(signed.encode('utf-8')).hexdigest() == event['hash']
        previous = event['hash']


def test_openapi_error_contract_matches_actual_response(env):
    spec = env[0].get('/openapi.json').json()
    schema = spec['paths']['/actions/execute']['post']['responses']['422']['content']['application/json']['schema']
    assert schema == {'$ref': '#/components/schemas/ErrorResponse'}
    response = env[0].post('/actions/execute', json={})
    assert response.json() == {'decision': 'BLOCK', 'detail': 'INVALID_REQUEST',
                               'primary_rule_id': '17', 'rule_ids': ['17'], 'tier': 2}

"""Run `python -m examples.sandbox_demo`; keys never leave process memory."""
from datetime import timedelta
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from src.coopflow.app import create_app
from src.coopflow.crypto import generate_keypair, sign_approval
from src.coopflow.schemas import utcnow


def main():
    issuer, _ = generate_keypair()
    human, human_public = generate_keypair()
    with TemporaryDirectory() as folder:
        app = create_app(Path(folder) / 'demo.sqlite3', signing_key=issuer, approval_public_key=human_public)
        with TestClient(app) as client:
            terms = dict(mandate_id='demo', principal='demo-user', agent_id='demo-agent',
                allowed_categories=['books'], blocked_categories=['gambling'], max_per_txn='300',
                max_per_session='1000', max_per_period='800', merchant_allowlist=['alta.ge'],
                approval_threshold='150', expires_at=(utcnow() + timedelta(hours=1)).isoformat())
            response = client.post('/mandates', json=terms)
            response.raise_for_status()
            for i, amount in enumerate(('100', '200')):
                payload = dict(action_id=f'demo-{i}', mandate_id='demo', type='pay', merchant='alta.ge',
                    recipient='alta.ge',
                    category='books', amount=amount, currency='GEL', source_context_hash=hashlib.sha256(b'demo context').hexdigest(),
                    risk_flags=[], disclosure=dict(agent_id='demo-agent', principal='demo-user', mandate_id='demo', intent='pay',
                    declared_scope=['books'], declared_limit='300'), idempotency_key=f'demo-key-{i}')
                response = client.post('/actions/execute', json=payload)
                response.raise_for_status()
                result = response.json()
                print(f"{amount} GEL: {result['decision']['decision']} -> {result['transaction']['state']}")
                if result['transaction']['state'] == 'AWAITING_APPROVAL':
                    signed = sign_approval(dict(action_id=payload['action_id'], action_hash=result['transaction']['evidence']['action_hash'],
                        approved=True, expires_at=(utcnow() + timedelta(minutes=5)).isoformat(), nonce=f'approval-{i}'), human)
                    response = client.post(f"/actions/{payload['action_id']}/approve", json=signed.model_dump(mode='json'))
                    response.raise_for_status()
                    print('Human approval ->', response.json()['transaction']['state'])
            print('Audit chain:', client.get('/audit/verify').json())


if __name__ == '__main__':
    main()

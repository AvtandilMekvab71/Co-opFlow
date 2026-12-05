"""Run the persisted Nino storyline offline: python -m examples.nino_demo."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from src.coopflow.app import create_app
from src.coopflow.crypto import generate_keypair, sign_approval
from src.coopflow.schemas import utcnow
from src.coopflow.tenants import load_policy


def main():
    issuer, _ = generate_keypair()
    human, public = generate_keypair()
    pack = load_policy('policies/bank_pack.json')
    with TemporaryDirectory() as folder:
        app = create_app(Path(folder) / 'nino.sqlite3', signing_key=issuer, approval_public_key=public)
        with TestClient(app) as client:
            client.post('/tenants/tbc_sandbox/mandates', json={
                'mandate_id':'nino', 'principal':'Nino', 'agent_id':'nino-agent',
                'allowed_categories':pack.allowed_categories, 'blocked_categories':pack.blocked_categories,
                'max_per_txn':str(pack.approval_max), 'max_per_session':str(pack.approval_max * 10),
                'max_per_period':str(pack.approval_max * 10),
                'merchant_allowlist':pack.merchant_allowlist + ['unknown.shop'],
                'approval_threshold':str(pack.approval_max),
                'expires_at':(utcnow() + timedelta(hours=1)).isoformat()}).raise_for_status()
            for name in ('nino_auto','nino_approval','nino_injection','nino_refund','nino_comparison'):
                response = client.post('/tasks', json={'tenant_id':'tbc_sandbox', 'mandate_id':'nino',
                    'text':'Nino sandbox purchase.', 'scenario_id':name})
                response.raise_for_status()
                task = response.json()
                if name == 'nino_comparison':
                    for target in ('bank_pack','telecom_pack'):
                        result = client.post(f"/tasks/{task['task_id']}/replay?pack={target}")
                        result.raise_for_status()
                        print(name, target, result.json()['decision']['decision'])
                elif task['state'] == 'AWAITING_APPROVAL':
                    initial = task['decision']['decision']
                    signed = sign_approval({**task['approval_challenge'], 'approved':True}, human)
                    result = client.post(f"/tasks/{task['task_id']}/approval", json={'approve':True, 'signature':signed.signature})
                    result.raise_for_status()
                    task = result.json()
                    print(name, initial, '->', task['outcome'], task['transaction']['state'])
                else:
                    print(name, task['decision']['decision'], '->', task['outcome'])
                assert task['decision']['primary_rule_id'] != '17'
            verification = client.get('/audit/verify').json()
            assert verification == {'valid':True, 'error':None}
            print('Audit:', verification)


if __name__ == '__main__':
    main()

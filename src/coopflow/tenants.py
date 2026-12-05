"""Validated tenant registry with separate databases and audited active selection."""
from pathlib import Path
from contextlib import closing

from .audit_log import AuditLog
from .crypto import public_key
from .gatekeeper import Gatekeeper
from .sandbox_rail import NotFound, SandboxRail
from .schemas import TenantListing, TenantPolicy, TenantSelection


ROOT = Path(__file__).resolve().parents[2]


class TenantRegistry:
    def __init__(self, db_path, signing_key, approval_public_key, policy_path=None):
        default_policy = TenantPolicy.model_validate_json(
            Path(policy_path or ROOT / 'policies/tbc_sandbox.json').read_text(encoding='utf-8'))
        self.default_id = default_policy.tenant_id
        policies = {default_policy.tenant_id: default_policy}
        for name in ('tbc_sandbox', 'geocell_sandbox'):
            if name not in policies:
                policies[name] = TenantPolicy.model_validate_json(
                    (ROOT / 'policies' / f'{name}.json').read_text(encoding='utf-8'))
        base = Path(db_path)
        self.rails = {}
        for tenant_id, policy in policies.items():
            # Filenames derive from validated built-in IDs, never request paths.
            path = base if tenant_id == self.default_id else base.with_name(f'{base.stem}.{tenant_id}{base.suffix}')
            self.rails[tenant_id] = SandboxRail(AuditLog(path), Gatekeeper(policy, public_key(signing_key)),
                                               signing_key, approval_public_key)
        self.control = self.rails[self.default_id].audit
        with self.control.transaction() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS tenant_selection (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tenant_id TEXT NOT NULL)')
            if not conn.execute('SELECT 1 FROM tenant_selection').fetchone():
                conn.execute('INSERT INTO tenant_selection VALUES(1,?)', (self.default_id,))
                self.control.append_event('system', 'tenant_selected', {'tenant_id': self.default_id}, conn)

    def active(self):
        # Read-only routing must remain available to inspect a corrupt audit.
        # Every policy check and write still verifies its tenant's chain atomically.
        with closing(self.control.connect()) as conn:
            selected = conn.execute('SELECT tenant_id FROM tenant_selection WHERE singleton=1').fetchone()
            if selected is None or selected['tenant_id'] not in self.rails:
                raise NotFound('TENANT_NOT_FOUND')
            return selected['tenant_id']

    def resolve(self, tenant_id=None):
        tenant_id = self.active() if tenant_id is None else tenant_id
        if tenant_id not in self.rails:
            raise NotFound('TENANT_NOT_FOUND')
        return self.rails[tenant_id]

    def select(self, tenant_id):
        self.resolve(tenant_id)
        with self.control.transaction() as conn:
            conn.execute('UPDATE tenant_selection SET tenant_id=? WHERE singleton=1', (tenant_id,))
            self.control.append_event('system', 'tenant_selected', {'tenant_id': tenant_id}, conn)
        return TenantSelection(tenant_id=tenant_id)

    def listing(self):
        return TenantListing(active_tenant_id=self.active(), tenants=[rail.gatekeeper.policy for rail in self.rails.values()])

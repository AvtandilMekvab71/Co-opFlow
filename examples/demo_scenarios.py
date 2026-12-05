"""Run all five offline demos: python -m examples.demo_scenarios."""
from pathlib import Path
from tempfile import TemporaryDirectory

from src.coopflow.crypto import generate_keypair
from src.coopflow.demo import DemoRunner, SCENARIOS
from src.coopflow.tenants import TenantRegistry


def main():
    with TemporaryDirectory() as folder:
        issuer, _ = generate_keypair()
        registry = TenantRegistry(Path(folder) / 'demo.sqlite3', issuer, None)
        runner = DemoRunner(registry)
        for scenario in SCENARIOS:
            result = runner.run(scenario)
            if result.comparison:
                print(scenario, {name: decision.decision for name, decision in result.comparison.items()})
                assert result.comparison['tbc_sandbox'].decision == 'REQUIRE_APPROVAL'
                assert result.comparison['geocell_sandbox'].decision == 'ALLOW'
            else:
                initial, final = result.runs[0], result.final_transaction
                print(f'{scenario}: {initial.decision.decision} -> {final.state}')
                expected = {'happy_path': ('ALLOW', 'SUCCEEDED'),
                            'human_escalation': ('REQUIRE_APPROVAL', 'SUCCEEDED'),
                            'prompt_injection_attack': ('BLOCK', 'BLOCKED'),
                            'refund_dispute': ('ALLOW', 'REFUNDED')}
                assert (initial.decision.decision, final.state) == expected[scenario]
            assert result.audit_valid
            print('  AuditLog.verify_chain():', (result.audit_valid, result.audit_error))
        assert registry.control.verify_chain() == (True, None)


if __name__ == '__main__':
    main()

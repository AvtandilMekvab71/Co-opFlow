# Co-opFlow v2 sandbox — reconciled Batch 1

Deterministic agent trust and payment control sandbox. No real funds or banking
credentials are involved. See [contracts.md](contracts.md) for the shared API,
signature protocol, policy semantics, and teammate integration guide.

Use Python 3.12+. From this repository directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn src.coopflow.app:app --reload
```

Interactive API: http://127.0.0.1:8000/docs. Test suite:

```powershell
python -m pytest -v
```

If `python` is not on PATH on this machine, the discovered runtime is
`C:\Users\Avtan\.local\bin\python3.12.exe`. Activation is optional:

```powershell
& '.\.venv\Scripts\python.exe' -m uvicorn src.coopflow.app:app --reload
& '.\.venv\Scripts\python.exe' -m pytest -v
& '.\.venv\Scripts\python.exe' -m examples.sandbox_demo
& '.\.venv\Scripts\python.exe' -m examples.demo_scenarios
```

The demo generates ephemeral signing keys in memory and exercises both direct
settlement and signed human approval against an isolated temporary database.
For a persistent server, inject `COOPFLOW_SIGNING_KEY` (base64 raw Ed25519 private
key) and `COOPFLOW_APPROVAL_PUBLIC_KEY` (base64 raw Ed25519 public key) through the
process environment. Private approval keys stay with the human approver.
Without an approval public key, all submitted approvals are rejected. Without
a persistent signing key, existing mandates become invalid after restart.
`COOPFLOW_DB` overrides the default ignored `data/sandbox.sqlite3` location.
Environment files are ignored but are not automatically loaded.

The v2 orchestrator scans structured merchant listings, produces self-disclosure,
and submits proposed actions to the deterministic rail. Mock mode is fully
offline. With `OPENAI_API_KEY` set, the default planner uses OpenAI tool calling;
`"mode": "mock"` always disables networking. `"mode": "live"` falls back to mock
when the key is absent or the network/API is unavailable. `OPENAI_MODEL` overrides
the default `gpt-4.1-mini`. Model output cannot change listing prices, recipients,
limits, or payment decisions. Raw goals and merchant descriptions stay local;
the planner sees an opaque goal digest, listing reference, price, and currency.

`GET /tenants` lists TBC and Geocell packs. `POST /tenants/active` with
`{"tenant_id": "geocell_sandbox"}` changes the persisted default. Each operational
endpoint accepts `?tenant_id=tbc_sandbox` or `?tenant_id=geocell_sandbox` to pin its
tenant independently of switching. Stores, spend, approvals, and audit chains
are isolated. The default TBC store remains `data/sandbox.sqlite3`; Geocell uses
`data/sandbox.geocell_sandbox.sqlite3`. `COOPFLOW_DB` relocates both stores.

The canonical packs are `policies/bank_pack.json` and `policies/telecom_pack.json`;
the original policy filenames are aliases. Bank allows amounts strictly below
150 GEL, requires approval from 150 through 300 GEL, and blocks amounts above
300 GEL. Telecom uses 250/400 GEL boundaries and permits unlisted pack merchants
when the signed mandate allows them. Both use a 120-second approval TTL and a
14-day refund window. Velocity, category, merchant and confidence settings live
in the packs. `policies/rules_catalogue.json` describes numbered rules in English
and Georgian.

General scanner flags require approval (#14); attempts to change payment
parameters block (#15). Missing payment slots ask for clarification (#11/#12).
Matching duplicate actions return BLOCK #18 with the original transaction.
Transaction states now use uppercase enums. Refund requests require a separate
human signature before money state changes; opening a dispute never moves money.
The deterministic `OutputGuard` refuses credential/prompt disclosure (#19) and
flags premature English/Georgian success claims (E17). Task and Issue schemas
are ready for the next batch's tracker and event APIs.

`POST /demo/run/happy_path` seeds and runs an isolated offline demo. Other names:
`human_escalation`, `prompt_injection_attack`, `refund_dispute`, and
`tenant_switch_comparison`. Responses include proposals, decisions, transactions,
and complete demo audit chains. `POST /demo/reset` rotates the demo session;
history, databases, and idempotency records remain intact. Demo stores live in
`data/demos/` (or beside the configured database) and stay gitignored. Demo human
approval keys are generated in memory and never authorize normal API actions.
The comparison uses the same 220 GEL unlisted-merchant purchase: Bank requires
approval and Telecom allows it under an equally broad signed mandate.
See [contracts.md](contracts.md) for `/agent/run` request examples and schemas.

This service is for local sandbox use with configurable tenants. A production deployment
needs authenticated tenant/principal routing, protected mandate issuance and
refund/dispute endpoints, key custody/rotation, and an externally anchored audit
head. The mandate creation endpoint intentionally issues test mandates.

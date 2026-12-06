# Co-opFlow v2 sandbox — Batch 3 tool calling and MCP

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
& '.\.venv\Scripts\python.exe' -m examples.nino_demo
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

The orchestrator scans structured merchant listings, produces self-disclosure,
and submits proposed actions to the deterministic rail. Free-text `POST /tasks`
orders in English or Georgian use two real OpenAI tool calls when
`OPENAI_API_KEY` is configured: `self_disclose`, then one typed action tool.
The model proposes payment fields; Gatekeeper alone decides. Filtered goal text
is sent to the configured provider, while identities use opaque references and
signing keys, mandate signatures, credentials and raw merchant descriptions are
excluded. Stored task/audit context remains hash-only.

`"mode":"mock"` or `COOPFLOW_PLANNER_MODE=mock` selects deterministic offline
parsing. Without a key, the planner also falls back offline. Configured live
timeouts, malformed tool output and API failures block #17 without execution.
`OPENAI_MODEL` overrides `gpt-4.1-mini`; timeout and language mappings live in
`policies/planner.json`. Tests select mock mode and fake all live transports.
The existing structured `/agent/run` adapter keeps its one-listing tool schema;
the same tracker, scanner, output guard and rail enforce its final result.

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
now back persisted task and issue APIs, trace cards, and SSE stage events.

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

Create a tracked task with `POST /tasks`:

```json
{"tenant_id":"tbc_sandbox","mandate_id":"nino","text":"Buy the selected item","scenario_id":"nino_auto"}
```

Issue a sandbox mandate first through `POST /tenants/tbc_sandbox/mandates`.
Inspect `/tasks`, `/tasks/{id}`, `/tasks/{id}/trace`, `/audit/{id}`, and
`/issues?status=open`. Operator acknowledgement/resolution changes issue metadata
only. User text, clarification answers and notes are retained as SHA-256 digests
and sanitized summaries. The output guard is wired into task and agent flows;
refusals and premature-success claims create persistent security/policy issues.

Tasks progress through disclosure, scanning and evaluation, then clarification,
approval, block or execution. Terminal tasks become `AUDITED` and retain their
`outcome`. The SSE endpoint `/tasks/{id}/events?follow=true` streams committed
transitions; `Last-Event-ID` resumes after reconnect. Without `follow`, it returns
the current backlog and closes. Pending tasks cannot move money until the human
signs the server's `approval_challenge`; see the signing example in contracts.
Clarification creates a linked child proposal and rechecks all rules.
`POST /tasks/{id}/replay?pack=telecom_pack` is an audited dry run that cannot settle.

`GET /scenarios`, `/policy-packs`, and `/rules` supply inspector metadata.
E01–E17 presets are available, with one-click isolated fixtures via
`POST /demo/run/E01` through `/demo/run/E17`. There are exactly three extra light
presets: `scam_interception`, `address_clarification`, `cod_to_prepaid`.

The MCP stdio adapter exposes `get_mandate_status`, `propose_action`,
`propose_payment`, `request_refund`, `open_dispute`, `fx_lookup`, `get_task_trace`,
and `verify_audit_chain`. Every tool goes through the existing tracker and policy
pipeline. Pending approval remains pending; MCP offers no approval bypass.
Start it from the repository root:

```powershell
.\.venv\Scripts\python.exe -m src.coopflow.mcp_server
```

It uses UTF-8 JSON-RPC stdio and needs no extra SDK dependency. MCP clients can
launch it as a standard subprocess. Share `COOPFLOW_DB`, `COOPFLOW_SIGNING_KEY`
and the approval public key with the API process to use the same sandbox state.

The signed mandate, typed intent, ephemeral `payment_token`, human approval and
atomic verification are labeled an **AP2 / ACP-inspired Agentic Payment & Mandate
Protocol** (`coopflow.ap2-acp-inspired.v1`). This is a sandbox design mapping,
not AP2/ACP wire compatibility or payment-provider certification. The token field
is an optional opaque sandbox placeholder, excluded from serialization and never
an authorization grant. See [contracts.md](contracts.md) for the complete mapping
and the [AP2](https://github.com/google-agentic-commerce/AP2) and
[ACP](https://www.agenticcommerce.dev/docs) references.

This service is for local sandbox use with configurable tenants. A production deployment
needs authenticated tenant/principal routing, protected mandate issuance and
refund/dispute endpoints, key custody/rotation, and an externally anchored audit
head. The mandate creation endpoint intentionally issues test mandates.

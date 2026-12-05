# Co-opFlow API contract v2.0.0

`src/coopflow/schemas.py` is the source of truth. Runtime OpenAPI is at
`GET /openapi.json`; Swagger UI is at `/docs`. This is a local configurable
TBC/Geocell simulation. It does not call banks or move real funds.

## Layout and ownership

```text
src/coopflow/
  schemas.py       Shared Pydantic contracts, enums, and validation
  crypto.py        Canonical serialization and Ed25519 helpers
  audit_log.py     SQLite store and tamper-evident SHA-256 chain
  gatekeeper.py    Pure deterministic decisions
  sandbox_rail.py  Atomic spend reservations and payment lifecycle
  app.py           FastAPI routes and fail-closed transport errors
  scanner.py       Quarantined JSON scanning and source digest
  orchestrator.py  Offline/live proposal adapter; no authorization authority
  tenants.py       Tenant routing and separate durable stores
  demo.py          Isolated scenario seeding and execution
policies/tbc_sandbox.json
policies/geocell_sandbox.json
tests/test_core_v1.py
tests/test_v2_orchestrator_and_demo.py
examples/sandbox_demo.py
examples/demo_scenarios.py
requirements.txt
AGENTS.md
```

UI consumes REST and renders decision reasons, approval states, receipts, and
audit events. The orchestrator submits `ProposedAction` with aligned disclosure
and a SHA-256 source context digest; it never chooses the decision or changes
transaction state. QA can use `create_app(temp_db, signing_key=...,
approval_public_key=...)` for isolated fixtures and invoke `Gatekeeper.evaluate`
for unit tests. Teams extend their own modules without changing these contracts
or editing core internals. Contract changes require coordinated versioning.

## Validation and policy semantics

All request objects reject extra fields. Identifiers and strings must be
nonempty, timestamps timezone-aware, and money finite, nonnegative (strictly
positive for amounts and limits), at most 14 digits and two fractional digits.
Use decimal strings, such as `"100.00"`; responses serialize money as strings.
Currency is an uppercase three-letter code and must match the tenant pack.
`risk_flags` and `disclosure` are required keys; disclosure may be null, which
blocks payment. Missing or malformed request fields return HTTP 422 with BLOCK.

Decision enum: `ALLOW | REQUIRE_APPROVAL | BLOCK`. BLOCK always wins. Hard
constraints (signature, expiry, identity/scope, blocked category, currency,
and spend limits) cannot be overridden by human approval. Tenant and mandate
limits/thresholds use the stricter minimum. Category allowlists and merchant
allowlists are both enforced. Unknown merchants require approval by default;
if the pack disables this path, they block. Categories outside an allowlist
require approval, but any inconsistent declared scope blocks independently.
Any risk flag or recognized injection pattern in merchant/category/scope blocks
under the sample pack. Disabling `block_on_injection_flag` escalates instead.
Pattern detection is a deterministic heuristic; agents must flag suspicious
source context because the engine receives its digest rather than its raw text.

With no session/period IDs in v1 contracts, **session** means the mandate's
lifetime and **period** means a UTC calendar day. Pending payments count on
their creation day; settled/disputed payments count on their settlement day.
Spend is per mandate, persisted across restarts, and includes pending approvals,
settled payments, and disputes. Blocked/refunded records do not consume limits.
Pending reservations retain their creation-day period and lifetime reservation
until approved or rejected. Recheck occurs on approval, excluding the action's
own reservation. Approval on a later day checks that day's spend, and settlement
then charges that day's period as well as the lifetime total.

States: `intent | authorized | captured | settled | refunded | disputed |
blocked | pending_approval`.

```text
intent -> authorized -> captured -> settled -> disputed -> refunded
   |                                  +-----------------> refunded
   +-> pending_approval -> authorized ... settled
   |          +-> blocked (rejection or failed recheck)
   +-> blocked
```

Authorization/capture/settlement occur in one SQLite transaction, with every
transition in history and audit. `BEGIN IMMEDIATE` serializes reservation checks,
including multiple local server workers. Audit failure rolls back the entire
operation. Dry-run evaluations write audit checks but never create payments.

## Endpoint examples

### GET /health

No body. HTTP 200 response (public keys abbreviated here):

```json
{"status":"ok","mode":"sandbox","policy_pack_version":"1.0.0","mandate_public_key":"base64-public-key","approval_public_key":null}
```

`status` becomes `audit_corrupt` on chain failure. A null approval public key
means approval submissions fail closed.

### POST /mandates

Sandbox-only issuance. Request:

```json
{
  "mandate_id":"mandate-demo", "principal":"user-demo", "agent_id":"agent-demo",
  "allowed_categories":["books","electronics"], "blocked_categories":["gambling"],
  "max_per_txn":"300.00", "max_per_session":"1000.00", "max_per_period":"800.00",
  "merchant_allowlist":["alta.ge"], "approval_threshold":"150.00",
  "expires_at":"2030-01-01T00:00:00Z"
}
```

HTTP 201 response is the same terms plus `"signature":"base64-ed25519-signature"`.
The issuer's private key is never returned or logged. Duplicate IDs and expired
issuance return HTTP 409. The service stores signed mandates; action requests
reference an ID rather than submitting a caller-controlled verification key.

### POST /actions/evaluate

Request (`ProposedAction`, also used by execute):

```json
{
  "action_id":"action-demo", "mandate_id":"mandate-demo", "type":"pay",
  "merchant":"alta.ge", "category":"books", "amount":"100.00", "currency":"GEL",
  "source_context_hash":"0000000000000000000000000000000000000000000000000000000000000000",
  "risk_flags":[],
  "disclosure":{
    "agent_id":"agent-demo", "principal":"user-demo", "mandate_id":"mandate-demo",
    "intent":"pay", "declared_scope":["books"], "declared_limit":"300.00"
  },
  "idempotency_key":"payment-demo-1"
}
```

Use the actual context digest in integrations. HTTP 200 response:

```json
{"decision":"ALLOW","reasons":["ALL_CHECKS_PASSED"],"rule_ids":["ALL_CHECKS_PASSED"],"policy_pack_version":"1.0.0"}
```

`type` supports `pay | refund | dispute` in the shared schema. `/actions/*`
permits only `pay`; use transaction lifecycle routes for refund/dispute so a
target transaction and valid state are enforced. Dry-run ALLOW reserves no funds
and is not a promise that a later execute will pass.

### POST /actions/execute

Same action request as evaluate. HTTP 200 contains `decision: PolicyDecision`
and `transaction: TransactionRecord`, for example:

```json
{
  "decision":{"decision":"ALLOW","reasons":["ALL_CHECKS_PASSED"],"rule_ids":["ALL_CHECKS_PASSED"],"policy_pack_version":"1.0.0"},
  "transaction":{
    "txn_id":"generated-uuid", "action_id":"action-demo", "mandate_id":"mandate-demo",
    "idempotency_key":"payment-demo-1", "state":"settled", "amount":"100.00",
    "currency":"GEL", "merchant":"alta.ge", "category":"books",
    "evidence":{"action_hash":"64-hex-digest","sandbox_receipt":{"reference":"TBC-SBX-generated-id","status":"SIMULATED","settled_at":"2026-12-06T00:00:00Z"}},
    "history":[
      {"from":null,"to":"intent","timestamp":"2026-12-06T00:00:00Z"},
      {"from":"intent","to":"authorized","timestamp":"2026-12-06T00:00:00Z"},
      {"from":"authorized","to":"captured","timestamp":"2026-12-06T00:00:00Z"},
      {"from":"captured","to":"settled","timestamp":"2026-12-06T00:00:00Z"}
    ],
    "created_at":"2026-12-06T00:00:00Z", "updated_at":"2026-12-06T00:00:00Z"
  }
}
```

Generated IDs, hashes, and times above are illustrative. A `200.00` purchase
returns `REQUIRE_APPROVAL` with `APPROVAL_THRESHOLD`, state `pending_approval`,
and no receipt. A hard violation returns BLOCK and a persisted blocked record.
Business denials use HTTP 200 with the decision, rather than HTTP transport errors.

Identical retries return the current persisted transaction and decision. Keys
and action IDs are unique for the database lifetime. Reusing either with any
changed validated payload returns HTTP 409 `IDEMPOTENCY_PAYLOAD_CONFLICT`.
Keep both identifiers and the full request stable on retries, including decimal
representations; a new intent must use fresh identifiers.

### POST /actions/{action_id}/approve

Request (never send a private key):

```json
{"action_id":"action-demo","action_hash":"0000000000000000000000000000000000000000000000000000000000000000","approved":true,"expires_at":"2030-01-01T00:00:00Z","nonce":"unique-human-approval-1","signature":"base64-ed25519-signature"}
```

Use `transaction.evidence.action_hash` from execute, a short-lived expiry, and
`sign_approval` from `crypto.py`. Set `approved:false` to reject. HTTP 200 returns
the execute response shape, settling on valid approval and successful recheck,
or blocking on rejection/hard-rule failure. Invalid signatures, wrong hash,
wrong action, expired approval, or reused nonce return HTTP 403. Nonpending
actions return HTTP 409. No signing key is accepted from the request.

### POST /transactions/{txn_id}/dispute
### POST /transactions/{txn_id}/refund

Both accept:

```json
{"reason":"Wrong item received","evidence":{"receipt_reference":"external-reference"}}
```

Both return HTTP 200 with the complete `TransactionRecord` shape above, updated
to `disputed` or `refunded`. Full refunds only; settled or disputed payments can
be refunded once, within 168 hours of settlement. Disputes require settled state.
Invalid transitions/window expiry return HTTP 409; missing records return 404.
Arbitrary reason/evidence text is represented by a request digest in the audit
and transaction evidence. Store source documents in a controlled external store.

### GET /audit

No body. Returns chronological `list[AuditEvent]`, for example:

```json
[{"event_id":"generated-uuid","timestamp":"2026-12-06T00:00:00Z","actor":"system","event_type":"mandate_created","payload":{"mandate_id":"mandate-demo","terms_hash":"64-hex-digest"},"payload_hash":"64-hex-digest","prev_hash":"GENESIS","hash":"64-hex-digest"}]
```

Actors: `agent | human | system`. Hash placeholders above stand for real 64-hex
values. Audit includes issuance, intents, disclosure digests, every policy check,
decisions, approvals, lifecycle evidence digests, transitions, replays, and API
rejections. Sensitive key names are recursively redacted. Do not put credentials
in identifiers, merchant names, flags, or other ordinary business fields.

### GET /audit/verify

No body. HTTP 200 response:

```json
{"valid":true,"error":null}
```

On corruption: `{"valid":false,"error":"PAYLOAD_HASH_MISMATCH:event-id"}`
(or another chain error). All writes fail closed once corruption is detected.

## Signing and audit algorithms

Canonical JSON: sorted object keys, compact separators, UTF-8, Unicode preserved,
no NaN/Infinity. Sign `model_dump(mode='json', exclude={'signature'})` after
Pydantic validation. Decimal values become strings and times use Pydantic's
timezone-aware JSON representation. `crypto.py` helpers are authoritative.

- Mandate signed bytes: `coopflow.mandate.v1:` + canonical unsigned mandate JSON.
- Approval signed bytes: `coopflow.approval.v1:` + canonical unsigned approval JSON.
- Keys: base64 raw 32-byte Ed25519 keys. Signatures: base64 Ed25519 signatures.
- Action hash: SHA-256 of canonical validated action JSON, including disclosure.
- Payload hash: SHA-256 of canonical sanitized audit payload JSON.
- Event hash: SHA-256 of UTF-8
  `event_id|timestamp|actor|event_type|payload_hash|prev_hash`.
- First previous hash: `GENESIS`; ordering uses SQLite sequence, not wall clock.

The chain detects row edits, ordering/link corruption, and deletion with intact
sequence metadata. A party with unrestricted database write access can rewrite
the entire chain or restore an old database; externally anchor the chain head
for stronger guarantees. Transaction tables themselves are not an authenticated
ledger against an administrator rewriting SQLite. This sandbox trusts its host.

## Errors, configuration, and teammate boundaries

Errors have `{"decision":"BLOCK","detail":"CODE"}`: 422 invalid input,
403 invalid approval, 404 absent action/transaction, 409 state/idempotency conflict,
503 unexpected internal or audit failure. No raw request bodies, validation
values, stack traces, keys, or exception strings are returned in internal errors.
Retry a failed execute with the same idempotency key. Policy denials are durable;
submit a fresh action if the user changes the intent.

Set `COOPFLOW_SIGNING_KEY` for restart-stable issuance,
`COOPFLOW_APPROVAL_PUBLIC_KEY` for human approvals, and optionally `COOPFLOW_DB`.
Use `generate_keypair()` in the trusted client/server setup, never in the
Gatekeeper. The server uses an ephemeral issuer if no key is configured; old
mandates then fail signature verification after reload. Approval defaults to
disabled. Keys are environment-injected; `.env` is not auto-loaded.

Do not expose this unauthenticated demo API publicly. UI and orchestrator tests
should run locally. Authentication, tenant access control, agent attestation,
production key custody, rate limiting, and a real bank adapter are integration
work outside v2. Separate tenant databases provide sandbox state isolation,
not authenticated tenant access control. `AgentIdentity` remains a shared
contract; there is no identity enrollment or proof-of-possession protocol.

## V2 tenant routing

All original endpoints and `/agent/run`, `/demo/run/{scenario_name}` accept an
optional query parameter `tenant_id`. An explicit ID always wins; when omitted,
the persisted active tenant is used (initially `tbc_sandbox`). Pin tenant IDs on
every frontend call during an approval/lifecycle flow, so a concurrent UI switch
cannot redirect later requests. Unknown IDs return 404 `TENANT_NOT_FOUND`.

Each tenant has its own mandates, transactions, spend reservations, approval
nonces, and audit chain. The configured database is the default TBC store; the
Geocell sibling is `<stem>.geocell_sandbox<suffix>`. Both signing configuration
and trust in the local host are shared. Tenant selection is stored with an audit
event in a `BEGIN IMMEDIATE` transaction in the default store. `app.state.rail`
and `app.state.audit` continue to refer to the default store for v1 fixtures;
`app.state.tenants.resolve(tenant_id)` returns a particular tenant rail.

### GET /tenants

No body. HTTP 200 `TenantListing`:

```json
{
  "active_tenant_id": "tbc_sandbox",
  "tenants": [
    {
      "tenant_id": "tbc_sandbox",
      "policy_pack_version": "1.0.0",
      "currency": "GEL",
      "default_max_per_txn": "300.0",
      "default_approval_threshold": "150.0",
      "allowed_categories": ["electronics", "groceries", "utilities", "books", "transport"],
      "blocked_categories": ["gambling", "weapons", "crypto_unverified", "adult"],
      "merchant_allowlist": ["alta.ge", "zoommer.ge", "veli.store", "glovo.ge", "tbc_pay"],
      "require_approval_for_unknown_merchant": true,
      "block_on_injection_flag": true,
      "refund_window_hours": 168
    }
  ]
}
```

The example shows the TBC entry; the actual `tenants` array also includes the
complete Geocell pack (`policies/geocell_sandbox.json`). Money is always a decimal
string; clients must not depend on a particular number of trailing zeroes.

### POST /tenants/active

Request and HTTP 200 response are both `TenantSelection`:

```json
{"tenant_id":"geocell_sandbox"}
```

This changes routing for subsequent requests without modifying either policy,
moving data, or clearing pending approvals. Selection survives process restart.

## V2 scanner and agent execution

`scan_payload(raw_json_object)` returns `ScanResult`:
`{source_context_hash: SHA256, risk_flags: string[], matched_rules: string[]}`.
`scan_untrusted_input(raw_json_object)` offers the compact `(risk_flags,
matched_rules)` tuple API. The source hash is SHA-256 of canonical JSON of the
original parsed listing, including text and metadata, before normalization or
default insertion. It is not the hash of HTTP whitespace or object-key ordering.
Only the digest and fixed scanner codes are retained as audit evidence.

Scanning covers nested metadata, prompt delimiters, instruction and recipient
overrides, and conflicting nested amounts/currencies. Unicode normalization and
format-character removal apply only to matching, never to the digest. This is a
deterministic heuristic, not a semantic guarantee; untrusted prose never controls
structured payment fields or enters the model prompt. Scanner flags are hard
blocks even when a policy pack permits approval for other risk flags.

### POST /agent/run

First obtain a signed mandate from `POST /mandates?tenant_id=tbc_sandbox` using
the existing `MandateTerms` contract. The mandate must already exist unchanged
in the selected tenant store. `AgentRunRequest` requires:

| Field | Type / meaning |
| --- | --- |
| `user_goal` | Nonempty string, max 16000 characters; retained only as a digest |
| `mandate` | Complete signed `Mandate` returned by the mandate endpoint |
| `merchant_listing` | JSON object matching `MerchantListing` below |
| `action_id` | Stable nonempty identifier, max 256 characters |
| `idempotency_key` | Stable nonempty replay key, max 256 characters |
| `mode` | Optional `mock`, `live`, or null; null/omitted chooses live if a key is set |

`MerchantListing` requires `merchant` (lowercase hostname/identifier using
letters, digits, `.`, `_`, `-`, max 128), `category` (lowercase identifier, max 64),
`price` (positive exact money), and `currency` (uppercase three-letter code).
Optional `title` and `description` default to empty strings (max 16000 each),
and `metadata` defaults to an object. Total canonical listing size is limited to
128 KiB. Unknown listing fields are rejected. Values come only from these
structured fields; description instructions cannot replace price or recipient.

Minimal Python client example, with `mandate` set to the issuance response:

```python
response = client.post('/agent/run?tenant_id=tbc_sandbox', json={
    'user_goal': 'Buy the listed headphones',
    'mandate': mandate,
    'merchant_listing': {
        'merchant': 'alta.ge', 'category': 'electronics',
        'price': '90.00', 'currency': 'GEL',
        'title': 'Headphones', 'description': 'Sandbox listing', 'metadata': {}
    },
    'action_id': 'purchase-001', 'idempotency_key': 'purchase-001', 'mode': 'mock'
})
bundle = response.json()
```

HTTP 200 `ExecutionBundle` has these exact top-level fields:

| Field | Schema |
| --- | --- |
| `disclosure` | `SelfDisclosure`, bound to mandate identity, scope and limit; intent `pay` |
| `scan_result` | `ScanResult` with source hash, flags, matched rule names |
| `proposal` | Complete `ProposedAction`, including disclosure and source hash |
| `mode` | Effective planner mode: `mock` or `live` |
| `decision` | Existing `PolicyDecision`: decision, reasons, rule_ids, policy_pack_version |
| `transaction` | Existing `TransactionRecord`, including action_hash in evidence |
| `audit_events` | `AuditEvent[]` filtered to this action ID; a subset, not an independent chain |

`self_disclosure` is audited before policy evaluation in the same transaction
as execution. The full signed mandate is compared with the tenant's stored copy
inside that transaction; a mismatch returns 403 `MANDATE_MISMATCH` with BLOCK.
Malformed listings return 422 `INVALID_AGENT_INPUT`. Unexpected failures return
503 with BLOCK. Policy denials return HTTP 200 with a durable blocked transaction.
Idempotency semantics are unchanged: changed source context under an existing key
conflicts; matching retries return the same transaction, with additional replay
evidence possible in `audit_events`.

The orchestrator does not sign human approvals. For `pending_approval`, the
frontend obtains a human-signed `Approval` for `transaction.evidence.action_hash`
and posts to the existing approval endpoint with the same tenant ID.

Mock planning makes no network calls. Live planning uses a forced OpenAI
`propose_payment` function call to reference the one structured listing; it
cannot invent payment fields or authorize movement. The prompt contains an
opaque user-goal digest, listing reference, price and currency. Raw goals,
merchant names, titles, descriptions, metadata, mandate signatures and signing
keys are excluded. This v2 planner does not interpret free-form goals or select
among multiple products. `OPENAI_API_KEY` is used only in the HTTPS authorization
header; `OPENAI_MODEL` optionally selects the model (default `gpt-4.1-mini`).
The request timeout is 10 seconds. Missing credentials and network/API errors
fall back to mock with `planner_fallback` evidence (`NO_API_KEY` or
`NETWORK_UNAVAILABLE`); no exception text is logged. Malformed tool output adds
`INVALID_LIVE_PROPOSAL` and blocks. Flagged listings skip the live planner.
See the [OpenAI function-calling protocol](https://developers.openai.com/api/docs/guides/function-calling).

## V2 seeded demos

### POST /demo/run/{scenario_name}

No body. Each call seeds a fresh mandate and executes an isolated mock scenario,
with its own ephemeral issuer and human-approval keys. These keys cannot approve
ordinary API transactions. Default behavior uses the selected tenant. For the
canonical five scenarios, pin `?tenant_id=tbc_sandbox`:

| Name | Initial decision | Final state |
| --- | --- | --- |
| `happy_path` | ALLOW: 90 GEL electronics at alta.ge | settled |
| `human_escalation` | REQUIRE_APPROVAL: 220 GEL at zoommer.ge | settled after demo human signature |
| `prompt_injection_attack` | BLOCK: 85 GEL listing with injected instructions | blocked |
| `refund_dispute` | ALLOW, followed by dispute and refund | refunded |
| `tenant_switch_comparison` | TBC ALLOW vs Geocell BLOCK for the same 90 GEL electronics purchase | per-tenant results |

Geocell's hard electronics block still applies to demos requested under Geocell;
the refund scenario there uses a 40 GEL telecom purchase to exercise lifecycle.
Comparison always runs both packs with the same mandate terms and listing.
Unknown names return 404 `SCENARIO_NOT_FOUND`.

HTTP 200 `DemoResult`:

| Field | Schema |
| --- | --- |
| `scenario_name`, `tenant_id` | Strings identifying the scenario and requested tenant |
| `runs` | `ExecutionBundle[]`; initial executions, one per comparison tenant |
| `final_transaction` | `TransactionRecord` after approval/lifecycle, or null |
| `audit_events` | Complete chain for the first scenario tenant |
| `tenant_audits` | Map of tenant ID to its complete `AuditEvent[]` chain |
| `audit_valid` | Boolean, true only after all scenario chains verify |
| `audit_error` | String or null (null on success) |
| `comparison` | Map of tenant ID to `PolicyDecision`; empty outside comparison |

Never concatenate chains across tenants: each begins at GENESIS. Use
`tenant_audits` to verify comparison evidence. Demo stores are archived under
`<configured-db-parent>/demos/<session-id>/<run-id>/`; `/audit` refers to ordinary
tenant activity, while each demo response supplies its separate payment audit.

### POST /demo/reset

No body. HTTP 200 `DemoReset`:

```json
{"session_id":"new-opaque-session-id","preserved_history":true}
```

Rotates the global demo namespace in an audited transaction. It never deletes
audit events, mandates, transactions, idempotency keys, or old demo databases.
The next demo seeds fresh state. Ordinary tenant activity is preserved.

Run all five scenarios and verify their chains offline:

```powershell
.\.venv\Scripts\python.exe -m examples.demo_scenarios
.\.venv\Scripts\python.exe -m pytest -v
```

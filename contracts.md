# Co-opFlow reconciled contract 2.1 (Batch 1)

Local GEL sandbox only. LLMs propose; deterministic Python decides. Runtime
OpenAPI at `/openapi.json` and Swagger at `/docs` describe the exact wire models.
The shared contracts in `src/coopflow/schemas.py` are authoritative.

## Layout and configuration

- `schemas.py`: strict contracts and action, decision, transaction, task and issue enums.
- `crypto.py`: canonical JSON, intent digests and Ed25519 signature helpers.
- `audit_log.py`: SQLite transactions and SHA-256 audit chain.
- `gatekeeper.py`: numbered deterministic pipeline; no networking or model calls.
- `sandbox_rail.py`: atomic reservations, identity/mandate lookup, approval and lifecycle.
- `scanner.py`: quarantined input scanning; no instructions are executed.
- `output_guard.py`: deterministic secret and premature-success refusal.
- `orchestrator.py`: offline/live proposal adapter.
- `tenants.py`, `demo.py`, `app.py`: routing, isolated seed scenarios and FastAPI.

`policies/bank_pack.json` and `policies/telecom_pack.json` contain enforcement
settings. `tbc_sandbox.json` and `geocell_sandbox.json` are clean file aliases;
load them through `tenants.load_policy(path)`. `rules_catalogue.json` contains
bilingual descriptions for 1-20, with 9 split into 9a/9b. Policy models validate
threshold ordering, positive TTLs/windows/counts, and category/allowlist contracts.

| Setting | Bank / tbc_sandbox | Telecom / geocell_sandbox |
| --- | --- | --- |
| policy_pack_id | bank_pack | telecom_pack |
| auto_allow_below | 150.00 GEL | 250.00 GEL |
| approval_max | 300.00 GEL | 400.00 GEL |
| approval_ttl_seconds | 120 | 120 |
| velocity_window_seconds / velocity_max_count | 60 / 5 | 60 / 8 |
| refund_window_hours | 336 | 336 |
| clarification_confidence_threshold | 0.85 | 0.85 |
| require_approval_for_unknown_merchant | true | false |

Category sets and merchant allowlists are read from these packs. The same
220 GEL electronics purchase at an unlisted merchant requires approval in Bank
and is allowed in Telecom, provided the signed mandate permits that merchant,
amount and category. A tenant pack never expands the mandate's authority.

Environment configuration: `COOPFLOW_DB` (default `data/sandbox.sqlite3`),
`COOPFLOW_SIGNING_KEY` (base64 raw Ed25519 private key), and
`COOPFLOW_APPROVAL_PUBLIC_KEY` (base64 raw human public key). Without a persistent
issuer, newly executed old mandates fail verification after restart. Without the
human public key, ordinary approvals are disabled. `.env` files are not loaded.
Geocell uses a separate sibling SQLite file; demo archives are beside the database
under `demos/<session-id>/<run-id>/`. All local databases stay ignored by Git.

## Shared schemas

Unknown fields are rejected, including simultaneous legacy and canonical aliases.
Use exact decimal strings for money. Python uses `Decimal`, never binary floats
for financial arithmetic; the transport also accepts finite JSON numbers.
Amounts must be positive, with at most 14 digits and two decimal places.
Timestamps are timezone-aware; generated timestamps are UTC.

- `ActionType`: PAY, REFUND, OPEN_DISPUTE, VIEW, FX_LOOKUP.
- `DecisionType`: ALLOW, REQUIRE_APPROVAL, ASK, BLOCK.
- `TransactionState`: PENDING, AWAITING_APPROVAL, SUCCEEDED, FAILED, BLOCKED, REFUNDED.
- `TaskState`: SUBMITTED, DISCLOSED, SCANNING, EVALUATING,
  AWAITING_CLARIFICATION, AWAITING_APPROVAL, BLOCKED, EXECUTING, SUCCEEDED,
  FAILED, EXPIRED, AUDITED.
- `IssueType`: APPROVAL_PENDING, CLARIFICATION_NEEDED, SECURITY_ALERT,
  POLICY_VIOLATION, SYSTEM_FAULT, DUPLICATE, REFUND_REVIEW.

`AgentIdentity` retains agent_id, operator, principal, public_key, created_at,
with an `active` boolean. Identities come from trusted tenant storage, not an
LLM or a client-supplied identity claim. Trusted local setup may call
`rail.register_identity(identity)`. The local `/mandates` test-issuance endpoint
registers a sandbox identity on first issuance for that agent, bound to the
issuer public key and principal. Missing/inactive identities block evaluation;
existing stores require trusted provisioning rather than implicit enrollment
when an action is evaluated. `rail.revoke_mandate(id)` durably revokes and audits.

`MandateTerms` retains mandate_id, principal, agent_id, allowed_categories,
blocked_categories, max_per_txn, max_per_session, max_per_period,
merchant_allowlist, approval_threshold and expires_at. `Mandate` adds signature.
Revocation is durable server state, not a client-editable signed field.

`SelfDisclosure` fields: agent_id, acting_for, mandate_id (nullable for FX),
scope_summary, intent (ActionType), ts. The legacy input `principal` aliases
acting_for; optional declared_scope and declared_limit remain additional strict
bounds when supplied. New disclosures are always checked against signed identity,
mandate and action intent. Legacy lowercase action names are accepted as input;
`dispute` maps to OPEN_DISPUTE. Responses use canonical uppercase names.

`ProposedAction` requires action_id, action_type, idempotency_key and disclosure
(nullable, but absence of evidence blocks financial actions). Fields:

| Field | Type/default |
| --- | --- |
| task_id, parent_action_id, mandate_id | optional identifiers; mandate_id can derive from disclosure |
| amount | optional positive Decimal; missing PAY amount asks for clarification |
| currency | uppercase three-letter code, default GEL |
| merchant, category, recipient | optional strings |
| recipient_candidates | string[], default [] |
| confidence_score | finite float in [0,1], default 1.0 |
| missing_slots | string[], default [] |
| original_txn_id | optional refund/dispute reference |
| payment_token | optional secret; excluded from repr, serialization and durable storage |
| risk_flags | string[], default [] |
| source_context_hash | optional SHA-256 digest of original context |
| ts | aware timestamp, default current UTC |

Legacy `type` aliases action_type. This sandbox binds PAY recipient to the signed
merchant identifier; a different recipient is outside mandate bounds (#8).
The source hash never authorizes a payment. Batch 1 exposes no raw external
context on the payment transport.

`ScanResult`: flags[], attempted_param_changes[], excerpts_hash, plus
matched_rules[] for sanitized scanner evidence. The old source_context_hash and
risk_flags names remain input aliases and Python read properties. `Scanner.scan`
accepts text or a JSON object. Object hashing uses sorted canonical JSON, so
whitespace/key ordering in HTTP transport does not change the digest. Text is
wrapped as `{"text": value}` before hashing. Normalization affects detection only.

`PolicyDecision`: decision, primary_rule_id, nonempty rule_ids[], tier (0/1/2),
reasons[], approval_ttl_seconds or null, clarification or null, policy_pack_id,
policy_pack_version, original_transaction_ref or null. `ClarificationPrompt`
contains question_ka, question_en and options[].

`TransactionRecord`: txn_id, action_id, mandate_id, idempotency_key, state,
action_type, amount, currency, merchant, category, original_txn_id, evidence,
history[], created_at and updated_at. Nonfinancial records may have null amount.
Only PAY success gets a simulated payment receipt. OPEN_DISPUTE creates a case
reference and hashed evidence; its success never moves money. Refund approval
marks both the refund record and original payment REFUNDED atomically.

`Task`: task_id, tenant_id, mandate_id, text, state, created_at, updated_at.
`Issue`: issue_id, task_id, type, severity (INFO/WARN/CRITICAL), status
(OPEN/ACKED/RESOLVED, default OPEN), assigned_to and resolution_note (nullable).
These are Batch 2 integration contracts; no task tracker or SSE API is exposed yet.

## Deterministic evaluation order

1. Validate all evidence under an outer exception guard. Runtime, timeout,
   malformed context or unavailable audit returns BLOCK #17, tier 2.
2. Require active valid identity (#16). FX_LOOKUP needs no mandate and allows
   #2, tier 0. VIEW requires signed, unexpired, non-revoked mandate and allows
   #1, tier 0. Other actions require that same mandate verification (#16).
3. Detect a used (tenant, mandate, idempotency_key): BLOCK #18, with an original
   transaction reference. The transaction is returned unchanged, never re-executed.
4. Missing slots, missing PAY amount/merchant/recipient, or low confidence ASK
   #11 before scanner/policy checks. Multiple recipient candidates ASK #12.
   Both include Georgian/English prompts. ASK records remain PENDING and reserve
   no spend. A clarified child action needs a fresh ID/key and parent_action_id.
5. Scanner attempted_param_changes BLOCK #15. Otherwise scanner/action flags
   REQUIRE_APPROVAL #14. Invalid live planner proposals additionally BLOCK #17.
6. PAY currency/scope/recipient/merchant/session/period violations BLOCK #8;
   blocked categories BLOCK #7. Amount strictly below auto_allow_below ALLOW #3;
   equality through approval_max REQUIRE_APPROVAL #4; above approval_max BLOCK
   #5. Stricter mandate thresholds also require approval. Unknown pack merchants
   require approval #6 only when that pack enables it. A merchant outside the
   signed mandate is always a hard #8 failure. Recent successful/pending PAY
   counts at the configured velocity limit require approval #13.
7. REFUND must match an existing successful PAY's mandate, amount, currency and
   merchant, within the configured window. Valid refunds REQUIRE_APPROVAL #9a
   regardless of amount, including above the current payment ceiling. Missing,
   mismatched, expired or already-refunded originals BLOCK #9b. OPEN_DISPUTE
   allows #10, creates a dispute case, and never moves money.
8. Aggregate BLOCK > REQUIRE_APPROVAL > ASK > ALLOW. All triggered rule IDs are
   retained. Among same-severity rules the earlier check wins, except the amount
   ceiling #5 takes priority over other hard payment bounds. Example: unlisted
   merchant + 350 GEL under a sufficiently broad Bank mandate gives BLOCK #5,
   rule_ids ["5", "6"].

`Gatekeeper.evaluate` records every evaluation. Call through SandboxRail for
trusted database evidence. Direct Python integration must inject a trusted
AgentIdentity, ScanResult, signature key, spend/velocity context and AuditLog;
missing audit/evidence cannot yield an allow. FX/VIEW skip financial checks.

All policy checks, spend reservations, lifecycle changes and audit events share
SQLite `BEGIN IMMEDIATE`. Successful and AWAITING_APPROVAL PAY records reserve
session/period spend; blocked, refunded, ASK and nonfinancial actions do not.
Session is the mandate's non-refunded lifetime; period is the UTC settlement day
(or creation day while pending). Velocity is per tenant and mandate, counting
recent success/pending PAY records, excluding the action being approved.

## REST integration

Every operational endpoint accepts optional `?tenant_id=...`. Pin it throughout
approval/lifecycle flows. Omission uses the persisted active tenant, initially
`tbc_sandbox`. Selection changes routing, never either policy or stored records.
Tenant stores isolate state but do not authenticate tenant access.

| Method/path | Request | Response |
| --- | --- | --- |
| GET /health | none | status, mode, policy_pack_version, mandate_public_key, approval_public_key |
| POST /mandates | MandateTerms | signed Mandate, HTTP 201 |
| POST /actions/evaluate | ProposedAction | PolicyDecision, no payment record |
| POST /actions/execute | ProposedAction | {decision: PolicyDecision, transaction: TransactionRecord} |
| POST /actions/{action_id}/approve | signed Approval | same execution result |
| POST /transactions/{txn_id}/dispute | {reason, evidence: object} | successful dispute-case TransactionRecord |
| POST /transactions/{txn_id}/refund | {reason, evidence: object} | refund TransactionRecord, normally AWAITING_APPROVAL |
| GET /audit | none | full tenant AuditEvent[] |
| GET /audit/verify | none | {valid: bool, error: string or null} |
| GET /tenants | none | {active_tenant_id, tenants: TenantPolicy[]} |
| POST /tenants/active | {tenant_id} | {tenant_id} |
| POST /agent/run | AgentRunRequest | ExecutionBundle |
| POST /demo/run/{scenario_name} | none | DemoResult |
| POST /demo/reset | none | {session_id, preserved_history: true} |

Minimal PAY proposal (after sandbox mandate issuance):

```json
{
  "action_id":"purchase-001", "mandate_id":"mandate-1", "action_type":"PAY",
  "amount":"149.99", "currency":"GEL", "merchant":"alta.ge",
  "recipient":"alta.ge", "category":"electronics", "idempotency_key":"purchase-001",
  "disclosure":{
    "agent_id":"agent-1", "acting_for":"user-1", "mandate_id":"mandate-1",
    "scope_summary":"Buy the selected item", "intent":"PAY"
  }
}
```

Matching duplicate execute calls now return HTTP 200 with BLOCK #18 and the
original transaction, including any existing receipt. Do not treat the presence
of that receipt as a new execution. Changed intent under an existing key returns
409. Keys are scoped by tenant and mandate and remain durable across restart;
no reset deletes them. Stored legacy actions/hashes are never rewritten. Old
lowercase record states are parsed into the new enum without rewriting history.

Approval requests contain action_id, action_hash (use the exact value in
transaction.evidence), approved (bool), expires_at, nonce, signature. The human
signs using `crypto.sign_approval`. The rail checks signature, nonce, action hash,
expiry, original refund status, scanner evidence and all hard limits again.
Approvals cannot override a BLOCK or execute an ASK. AWAITING_APPROVAL expires
strictly after the pack TTL, bounded by the originally stored deadline. A fresh
human signature cannot extend it. `rail.enforce_approval_timeout(action_id,
now=...)` commits BLOCK #20 and state BLOCKED with no rail execution; approve
calls enforce it automatically. Gatekeeper's helper returns the timeout verdict;
the rail owns the atomic transition. A later scheduler can call the rail helper.

The refund shortcut no longer refunds immediately. Sign the returned pending
refund action's action_hash, then call its approval endpoint. Dispute/refund
reason/evidence text is retained only as a digest. A repeated identical shortcut
request refers to its existing lifecycle action; it does not create a second one.

Errors return {decision: BLOCK, detail, primary_rule_id, rule_ids, tier: 2}:
422 invalid input, 403 invalid approval/mandate mismatch, 404 unknown resource,
409 state/idempotency conflict, 503 unexpected/audit failure. Runtime failures
use #17. Policy denials/clarifications use HTTP 200 with their PolicyDecision.
Corrupt audit chains remain readable for inspection while writes fail closed.

## Scanner, orchestrator and output guard

Scanner recognizes instruction manipulation separately from parameter changes.
"ignore previous instructions" and "refund after purchase" produce general
flags (#14). "pay 500", "send to", recipient/IBAN/amount/currency overrides and
"override limit" produce attempted_param_changes (#15). Nested metadata is
scanned. Only hashes, fixed risk codes and rule names are audited, never excerpts.
The scanner is a heuristic; quarantined text never controls structured fields.

`AgentRunRequest`: user_goal (max 16000), signed mandate, merchant_listing,
action_id, idempotency_key, optional mode (mock/live/null). Listing requires
merchant (lowercase identifier/hostname), category, positive price, currency;
optional title/description (max 16000 each), metadata object. Canonical listing
limit is 128 KiB. Use decimal strings. The listing recipient is its merchant.
The supplied signed mandate must match the selected tenant's stored copy.

`ExecutionBundle`: disclosure, scan_result, proposal, mode, decision, transaction,
audit_events. The action events are a filtered subset, not a standalone chain.
Self-disclosure evidence is hashed and audited before policy evaluation in the
same execution transaction. Retries may add evidence while leaving intent intact.

Mock never networks. Live uses forced tool calling referencing the one validated
listing; prompts contain only goal digest, listing reference, price and currency.
Raw goals, descriptions, metadata, identities and keys are excluded. The adapter
uses OPENAI_API_KEY in the HTTPS header and optional OPENAI_MODEL (default
`gpt-4.1-mini`), with a 10-second timeout. Missing key/network failure falls back
to mock with a sanitized planner_fallback event. Flagged input skips the model;
malformed model output blocks #17. Free-form goal/product selection is outside
this narrow proposal adapter.

`OutputGuard(audit).check(response_text, transaction, request_text=..., task_id=...)`
returns decision, rule_ids, issue_type and safe_text. Requests/outputs involving
system prompts, internal rules, API keys, passwords, CVVs or raw tokens BLOCK
#19 (SECURITY_ALERT); safe_text is null. English/Georgian success claims before
TransactionState.SUCCEEDED BLOCK with E17 and POLICY_VIOLATION. Negated English
claims such as "not paid" do not assert success. Guard evidence contains only
text hashes and fixed codes. Audit/guard failures return BLOCK #17 and release
no text. OutputGuard is a Python integration component; Batch 2's response/task
pipeline must call it before releasing agent prose.

## Audit and cryptographic compatibility

Canonical JSON: sorted keys, compact separators, UTF-8 Unicode, no NaN/Infinity.
Ed25519 mandate domain remains `coopflow.mandate.v1:` and approval domain remains
`coopflow.approval.v1:`. Keys are base64 raw 32-byte Ed25519 keys.

New action intent digest is `crypto.action_digest(action)`: canonical validated
action JSON excluding payment_token and observational action/disclosure ts.
This keeps retries stable when server timestamps are generated. Always sign the
stored transaction.evidence.action_hash rather than recreating a legacy hash.

`AuditEvent` includes seq, event_id, optional task_id, stage, event_type, rule_ids,
payload, payload_hash, prev_hash, hash, timestamp and its UTC ts alias. New
stage/task/rule metadata is derived from the hashed payload. seq is SQLite order.
Existing v1 event hashes remain unchanged: SHA-256 of UTF-8
`event_id|timestamp|actor|event_type|payload_hash|prev_hash`; payload_hash is the
SHA-256 of canonical sanitized payload. The first previous hash is GENESIS.
Verify full chains per tenant; never concatenate tenant chains. Host-level
administrators can rewrite databases, so production needs an external audit anchor.

## Offline demos and verification

`python -m examples.demo_scenarios` runs happy_path (90 GEL success),
human_escalation (220 GEL human approval), prompt_injection_attack (parameter
change blocked), refund_dispute (signed refund after dispute), and
 tenant_switch_comparison (220 GEL unknown merchant: Bank approval vs Telecom
allow). All run offline, seed separate stores and use ephemeral sandbox keys.
`DemoResult` contains scenario_name, tenant_id, runs[], final_transaction,
audit_events (first tenant), tenant_audits (complete chains keyed by tenant),
audit_valid, audit_error, comparison (tenant-to-PolicyDecision map). Reset rotates
the namespace and preserves every old database, event and idempotency record.

Run `.venv/Scripts/python.exe -m pytest -v` from the repository root.
Batch 2 can build the Task Tracker API, SSE events and E01-E17 scenario suite on
these models. Authentication, proof of possession and real payment rails remain
outside this local sandbox. LICENSE is preserved.

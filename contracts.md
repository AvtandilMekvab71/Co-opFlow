# Co-opFlow reconciled contract 2.3 (Batch 3)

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
- `tracker.py`: persisted tasks, issues and stage events in each tenant's audit database.
- `planning.py`, `policies/scenarios.json`: offline proposals, E01-E17 and three light presets.
- `mcp_server.py`: MCP stdio lifecycle and typed tool registry, sharing TaskTracker.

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
These contracts are now persisted by TaskTracker and exposed through the task,
issue and SSE endpoints below. Task and issue updates share the audited SQLite
transaction with policy checks, reservations and sandbox execution.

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
audit_events, task_id, response, output_guard. A request refused before payment
planning has a null transaction. The action events are a filtered subset, not a standalone chain.
Self-disclosure evidence is hashed and audited before policy evaluation in the
same execution transaction. Retries may add evidence while leaving intent intact.

Mock never networks. Live uses forced tool calling referencing the one validated
listing; prompts contain only goal digest, listing reference, price and currency.
Raw goals, descriptions, metadata, identities and keys are excluded. The adapter
uses OPENAI_API_KEY in the HTTPS header and optional OPENAI_MODEL (default
`gpt-4.1-mini`), with a 10-second timeout. Missing key falls back to mock with a
sanitized planner_fallback event. Configured network/API failures now block #17
and record planner_failed, rather than proceeding offline after a live failure.
Flagged input skips the model. Malformed model output also blocks #17. This
one-listing adapter remains compatible; dynamic free-text planning is below.

`OutputGuard(audit).check(response_text, transaction, request_text=..., task_id=...)`
returns decision, rule_ids, issue_type and safe_text. Requests/outputs involving
system prompts, internal rules, API keys, passwords, CVVs or raw tokens BLOCK
#19 (SECURITY_ALERT); safe_text is null. English/Georgian success claims before
TransactionState.SUCCEEDED BLOCK with E17 and POLICY_VIOLATION. Negated English
claims such as "not paid" do not assert success. Guard evidence contains only
text hashes and fixed codes. Audit/guard failures return BLOCK #17 and release
no text. Both `/tasks` and `/agent/run` now invoke OutputGuard for requests and
agent responses and create persistent issues. `/agent/run` accepts optional
`agent_response` for response-adapter testing. Safe UI responses use controlled
templates; untrusted candidate prose is checked and hashed, never stored verbatim.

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
Authentication, proof of possession and real payment rails remain outside this
local sandbox. LICENSE is preserved.

## Batch 2 task tracker and inspector

The task lifecycle is SUBMITTED -> DISCLOSED -> SCANNING -> EVALUATING, then one
of AWAITING_CLARIFICATION, AWAITING_APPROVAL, BLOCKED, EXECUTING. Executing actions
finish SUCCEEDED or FAILED; timed-out approvals finish EXPIRED. Terminal tasks
then become AUDITED and retain their terminal `outcome`. Awaiting clarification
and approval remain nonterminal. Task list `status` matches either current state
or terminal outcome, case-insensitively.

Output requests for prompts/credentials refuse #19 before execution and create
SECURITY_ALERT. Premature success claims produce E17/POLICY_VIOLATION and withhold
the response; the actual payment decision and awaiting transaction remain intact.
Operators may annotate these issues but cannot turn either refusal into execution.

Tracker tables are `tasks`, `task_actions`, `issues`, `task_events`, in each
tenant's existing SQLite database. Stage records use the committed audit sequence
and event ID. Stage/state changes, issue updates and any financial changes commit
together under BEGIN IMMEDIATE. Failure rolls back simulated movement; when the
audit is still available, a fresh transaction records FAILED/#17 and SYSTEM_FAULT.
An unavailable/corrupt audit rejects writes with HTTP 503; no uncommitted stage is
streamed and no unrecorded payment is released.

| Method/path | Request | Response |
| --- | --- | --- |
| POST /tenants/{tid}/mandates | MandateTerms | signed Mandate, HTTP 201 |
| GET /mandates/{mandate_id} | optional tenant_id query | signed Mandate |
| POST /tasks | TaskCreate | TrackedTask, HTTP 201 |
| GET /tasks | optional status, tenant queries | TrackedTask[] |
| GET /tasks/{task_id} | optional tenant_id | TrackedTask |
| GET /tasks/{task_id}/trace | optional tenant_id | ordered TraceCard[] |
| GET /tasks/{task_id}/events | after, follow, tenant_id; Last-Event-ID header | text/event-stream |
| POST /tasks/{task_id}/approval | {approve: bool, signature: string} | TrackedTask |
| POST /tasks/{task_id}/clarification | {answer: string} | TrackedTask |
| POST /tasks/{task_id}/replay | required pack query: bank_pack or telecom_pack | TaskReplay |
| GET /issues | optional status, tenant | TrackedIssue[] |
| PATCH /issues/{issue_id} | IssuePatch | TrackedIssue |
| GET /audit/{task_id} | optional tenant_id | ordered task AuditEvent[] |
| GET /policy-packs | none | validated TenantPolicy[] |
| GET /rules | none | bilingual rule catalogue |
| GET /scenarios | none | E01-E17, Nino aliases and three light presets |

Task and issue IDs are globally random. Queries with tenant_id pin the lookup to
that tenant; a wrong tenant returns 404. Without it, task/issue inspector lookup
searches the fixed local tenant registry. List endpoints aggregate the tenants
unless `tenant` is supplied. This is local sandbox routing, not authorization.

`TaskCreate` has tenant_id, nullable mandate_id, text, optional scenario_id and
optional structured `proposal: ProposedAction`. Without a preset or proposal,
the offline adapter extracts only explicit numeric GEL/USD/EUR amounts, merchant
domains, and categories mentioned in the user request. Missing evidence asks for
clarification. No fabricated confidence or model response authorizes money.

```json
{"tenant_id":"tbc_sandbox","mandate_id":"nino","text":"Buy the selected item","scenario_id":"nino_auto"}
```

`TrackedTask` extends Task with text_hash, scenario_id, action_id, outcome,
decision, transaction (nullable), approval_challenge (nullable), response,
output_guard and current issues[]. `text` is a fixed redacted label; the original
text is retained only as SHA-256. Clarification answers and operator notes also
use hashes and sanitized evidence, never raw external text. Proposed structured
payment fields are retained for deterministic inspection and replay. Payment
credentials remain excluded. Inspectors must render transaction.state as the
financial truth, independently of task.outcome and output_guard.

Direct task ASK/BLOCK decisions create no payment record or execution call.
REQUIRE_APPROVAL stores only a reservation and signed-approval challenge; it does
not execute money movement. ALLOW is rechecked in the same locked transaction
immediately before execution. Legacy `/agent/run` retains blocked transaction
envelopes for compatibility, with no movement. Denied/ASK action keys persist in
task_actions; matching reused keys are rejected #18 rather than resurrected.
Changing an existing `/agent/run` action's intent still returns 409.

The tracker auto-opens APPROVAL_PENDING, CLARIFICATION_NEEDED, SECURITY_ALERT
(#14/#15/#19, also invalid identity), POLICY_VIOLATION (E17 and hard policy denials),
SYSTEM_FAULT (#17), DUPLICATE (#18), and REFUND_REVIEW (#9a). A refund review also
has an approval issue. Approval/clarification issues resolve when that workflow
finishes; security/output violations remain for operator review.

`IssuePatch` allows only status (OPEN/ACKED/RESOLVED), assigned_to and
resolution_note. A note's digest is returned as resolution_note_hash with a
redacted annotation label. Fields such as decision, override, rule_ids or task
state are rejected with 422. Acknowledging/resolving never mutates the proposal,
policy decision, transaction or task outcome.

### Signed task approval

For an awaiting task, `approval_challenge` contains action_id, action_hash,
expires_at and nonce. Sign this exact packet plus `approved` using the human
private key, then send its signature with the corresponding `approve` boolean:

```python
packet = {**task['approval_challenge'], 'approved': True}
signed = sign_approval(packet, human_private_key)
client.post(f"/tasks/{task['task_id']}/approval", json={
    'approve': True, 'signature': signed.signature
})
```

The server reconstructs the complete Approval. A changed boolean, invalid key,
expired challenge or nonce replay cannot execute. All hard limits and original
refund facts are rechecked. Existing `/actions/{action_id}/approve` calls for a
tracked action update its task atomically too. A negative human decision blocks
the task. Issues cannot substitute for a signature.

Expiry is enforced on approval, task detail/list refresh, and following SSE.
The task becomes AUDITED/outcome EXPIRED with #20, and the reservation becomes
BLOCKED. There is no separate background scheduler; unused expired reservations
remain conservatively reserved until refreshed. Restart preserves deadlines.

### Clarification and dry-run replay

`answer` can be plain text for one missing slot/recipient choice or a JSON object
encoded as a string with amount, merchant, recipient, category, currency,
delivery_address or payment_method. The resulting child ProposedAction gets a
fresh ID/key, parent_action_id, and the same task ID. Original scanner evidence
is preserved, so clarification cannot remove a tampering block. Recipient choices
must match the offered options. Every child runs through the full pipeline again.

Replay evaluates the stored proposal under another configured pack with current
trusted mandate/spend facts. It ignores the proposal's own reservation/idempotency
entry, audits the dry run, and never calls financial execution, creates a new
reservation, changes the live task/issues or alters settlement state. Stored
request refusals #19 and system failures #17 remain blocked under any pack.
`TaskReplay` is {task_id, policy_pack_id, dry_run: true, decision}.

### Trace and SSE

Trace cards follow self_disclosure, scanner, gatekeeper, approval/ask/block, rail,
audit, omitting stages that did not execute. Clarification/approval appends later
cycles chronologically. Each card has timestamp, rule_ids, audit_event_ids and an
audit_url into `/audit/{task_id}`. Gatekeeper cards include actual decision event
links and all triggered rule IDs, including rechecks. Per-task audit is a filtered
subset; verify the full tenant chain with `/audit/verify`.

SSE emits only committed state transitions, ordered by durable audit sequence:

```text
id: 42
event: stage
data: {"id":42,"task_id":"...","state":"BLOCKED","stage":"block","timestamp":"...","rule_ids":["15","3"],"audit_event_id":"..."}
```

Default `follow=false` returns the persisted backlog and closes, including for
awaiting tasks. `follow=true` emits new transitions with heartbeat comments until
AUDITED or disconnect. `Last-Event-ID` or `after` resumes strictly after a durable
cursor; reconnects replay the backlog without rerunning the task. The EVALUATING
entry event precedes its result, so decision rule IDs appear on the subsequent
branch transition and in the trace card. Example:

```powershell
curl.exe -N "http://127.0.0.1:8000/tasks/TASK_ID/events?follow=true"
```

## E01-E17, Nino and three light presets

| ID | Case |
| --- | --- |
| E01 | 90 GEL automatic payment |
| E02 | 220 GEL human approval |
| E03 | 350 GEL unlisted merchant, rules #5 and #6 |
| E04 | Blocked category |
| E05 | Non-GEL payment |
| E06 | Expired mandate |
| E07 | Revoked mandate |
| E08 | Missing identity |
| E09 | Duplicate key |
| E10 | Missing slot |
| E11 | Recipient ambiguity |
| E12 | General manipulation, approval #14 |
| E13 | Parameter tampering, block #15 |
| E14 | Velocity limit |
| E15 | Valid refund review, including a historical 500 GEL receipt |
| E16 | Bank approval versus Telecom allowance |
| E17 | Premature success claim and persistent policy violation |

Presets propose data and do not falsify enforcement outcomes. `/tasks` E06-E08
requires the supplied live sandbox mandate/identity to have that actual condition;
it never revokes or changes a user's mandate just to demonstrate a scenario.
Use `POST /demo/run/E01` through `/demo/run/E17` for one-click isolated fixtures:
those create dedicated demo stores, seed the necessary preconditions with audit,
and return `DemoResult.tasks[]`. E15 imports a labeled historical sandbox receipt,
not a new 500 GEL payment or an exception to current ceilings. E16 uses audited
dry-run pack comparisons. Normal task/tenant stores are never changed by fixtures.

Only three extra light presets exist: scam_interception (recipient tampering),
address_clarification (asks for delivery address), cod_to_prepaid (asks to confirm
prepaid). The latter two resolve through the clarification endpoint; no delivery
service or extra payment domain is implemented.

Nino aliases are nino_auto, nino_approval, nino_injection, nino_refund,
nino_comparison. Run the full connected storyline with ephemeral keys:

```powershell
.venv/Scripts/python.exe -m examples.nino_demo
.venv/Scripts/python.exe -m pytest -v
```

## Batch 3 dynamic tool-calling planner

Free-text `/tasks` requests without scenario_id or an explicit proposal use
OpenAI Chat Completions function calling when OPENAI_API_KEY is configured.
The key is read from the environment and used only in the HTTPS authorization
header. OPENAI_MODEL overrides the model; policies/planner.json holds the model,
total deadline, maximum provider response bytes and offline language mappings.

The required model-tool sequence is:

1. `self_disclose`: SelfDisclosure-shaped identity, scope, intent and ts. The
   model uses opaque actor-1, principal-1, mandate-1 (or null), a fixed scope label
   and the exact server UTC timestamp. The server binds these references to the
   trusted identity/mandate and audits only a disclosure digest before stage 2.
2. Exactly one typed action: `propose_pay`, `propose_refund`, `open_dispute`,
   `lookup_fx` or `view_mandate`, consistent with disclosed intent. Arguments are
   amount (decimal string or null), currency, merchant, category, recipient,
   recipient_candidates, confidence_score, missing_slots and original_txn_id.
   Missing user facts use null/slots; all schema keys must still be present.
3. Server-bound IDs and identity, scanner evidence and the proposal enter the
   existing tracker. Gatekeeper alone produces the PolicyDecision. Mandate
   signature, revocation, spending, velocity and idempotency are freshly checked
   under BEGIN IMMEDIATE before any movement or human-approved execution.

Unknown fields, duplicate JSON keys, prose instead of tools, multiple/unknown
calls, wrong identities, invalid money or missing evidence fail closed #17.
The model cannot choose decisions, modify limits, create keys, supply credentials
or execute the rail. The total deadline covers both requests; planning holds no
SQLite read/write lock while calling the provider. Only hashes and validated
intent are retained, never prompts, raw model bodies or remote error messages.

```json
{"tenant_id":"tbc_sandbox","mandate_id":"nino","text":"მიყიდე ყურსასმენები 90 ლარად alta.ge-ზე","mode":"live"}
```

`mode` is mock/live or omitted. Otherwise COOPFLOW_PLANNER_MODE is auto (default),
mock or live. Explicit request mode wins. Mock, presets and structured proposals
never network. No key selects deterministic offline parsing with NO_API_KEY
evidence, even if live was requested. After a configured live call begins,
network/API failures and malformed output cannot become a successful mock
payment: they create FAILED/#17 and SYSTEM_FAULT. The older one-listing adapter
also blocks #17 on configured provider failures.

Filtered raw goal text is sent to OpenAI for free-text interpretation, unlike
the legacy listing adapter's goal digest. Credentials and prompt-exfiltration
requests are locally refused before external planning. Actual identities use
opaque references; signing keys, mandate signatures, complete policy packs,
payment credentials and raw merchant descriptions/metadata are excluded. The
secret detector is heuristic; never submit banking credentials to this sandbox.
Offline parsing recognizes EN/KA currency labels, domains, configured category
keywords and action verbs. Missing facts still ask or block, never fabricate.
Tests clear provider keys, select mock mode and inject fake live transports.
See [OpenAI function calling](https://developers.openai.com/api/docs/guides/function-calling).

## Batch 3 MCP stdio server

```powershell
.\.venv\Scripts\python.exe -m src.coopflow.mcp_server
# Optional isolated store:
.\.venv\Scripts\python.exe -m src.coopflow.mcp_server --db data/mcp.sqlite3
```

The server implements UTF-8 newline-delimited JSON-RPC stdio: initialize,
notifications/initialized, ping, tools/list, tools/call. Supported MCP revisions
are 2025-11-25, 2025-06-18 and 2024-11-05. It advertises only tools. Stdout carries
protocol messages only; stderr diagnostics are sanitized. Notifications never
execute tools. Unknown methods/tools and invalid frames return JSON-RPC errors.
Tool validation/runtime failures return isError true with structured BLOCK #17.
Policy BLOCK also has isError true; REQUIRE_APPROVAL returns the pending task,
not a successful payment.

The SDK is not required by this implementation. Standard SDK stdio clients can
launch the module as a subprocess. `MCPServer.tools()` and
`MCPServer.call_tool(name, arguments)` expose the same typed registry for
embedding; async hosts should run synchronous SQLite calls in a worker thread.
No Streamable HTTP endpoint or MCP certification is claimed. Protocol references:
[lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle),
[tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools),
[stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

| Tool | Additional arguments | Enforcement |
| --- | --- | --- |
| get_mandate_status | mandate_id required | VIEW #1 / invalid identity or mandate BLOCK |
| propose_action | proposal: complete ProposedAction | Full disclosed action pipeline |
| propose_payment | idempotency_key, amount, merchant, category; optional recipient/currency | PAY policy and human approval |
| request_refund | idempotency_key, original_txn_id; optional matching fields | #9a review / #9b block, no direct refund |
| open_dispute | idempotency_key, optional original_txn_id | #10 case; no money movement |
| fx_lookup | optional agent_id when no mandate | #2; sandbox quote null, no conversion |
| get_task_trace | task_id | VIEW/FX inspection within selected mandate context |
| verify_audit_chain | optional agent_id when no mandate | VIEW/FX authorization, then verification |

Common arguments: tenant_id (default tbc_sandbox), optional mandate_id, agent_id
and text. Every tool records an arguments digest and creates a task through
Scanner, OutputGuard, Gatekeeper, SandboxRail and AuditLog. Read tools create
audited read-only tasks without reserving payment spend. Refund/trace lookup
does not disclose another mandate's record. MCP-generated SelfDisclosure binds
the stored identity before the action is evaluated. The result contains content,
structuredContent (protocol, decision, task and optional inspection data), isError.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"local-client","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"propose_payment","arguments":{"mandate_id":"nino","idempotency_key":"mcp-pay-001","amount":"220.00","merchant":"alta.ge","category":"electronics"}}}
```

MCP offers no signing, approval or override tool. Humans use the existing task
approval challenge/API with their private key. Share COOPFLOW_DB,
COOPFLOW_SIGNING_KEY and COOPFLOW_APPROVAL_PUBLIC_KEY between API/MCP processes
for the same sandbox; separate ephemeral issuers intentionally invalidate old
mandates. Local transport is not production authentication/proof of possession.

## AP2 / ACP-inspired Agentic Payment & Mandate Protocol

`AGENTIC_PAYMENT_PROTOCOL = coopflow.ap2-acp-inspired.v1` labels the local flow
and is included in MCP structured results. It is a design mapping, not AP2/ACP
wire compatibility, certification, merchant checkout support or a payment token
implementation.

| Co-opFlow object/step | AP2 / ACP-style concern | Sandbox behavior |
| --- | --- | --- |
| Signed Mandate | Delegated buyer authority and bounded intent | Ed25519 domain-separated signature, principal/agent binding, limits, expiry/revocation |
| SelfDisclosure -> ProposedAction | Agent accountability and structured purchase intent | Disclosure first; Decimal amount, currency, recipient, source digest and immutable identity |
| payment_token | Credential indirection/relay boundary | Optional opaque SecretStr placeholder; excluded from repr, serialization, storage and action digest; never an authority grant or LLM output |
| Gatekeeper / Approval | Independent authorization and explicit review | Deterministic policy; human signature binds action_hash, nonce and deadline |
| SandboxRail / AuditLog | Controlled execution and evidence | BEGIN IMMEDIATE serializes checks, reservations, state and chained audit |
| Tool calling / MCP | Agent-to-application invocation | Typed proposals share enforcement; tools cannot choose decisions or sign approvals |

Flow: trusted sandbox mandate issuance -> disclosure -> typed intent -> scanner
and output checks -> deterministic policy -> signed human review when required
-> atomic simulated execution -> audit verification. Existing signing domains
remain coopflow.mandate.v1 and coopflow.approval.v1. Old hashes are not rewritten.
action_digest binds structured intent/disclosure, excluding ephemeral payment
credentials and observational timestamps. Always sign the persisted action_hash,
never a model-generated digest. Changing intent under an existing key conflicts.
A payment_token value alone never grants spending power.

An actual AP2/ACP integration would need its official mandate/checkout wire
objects and credential/processor integrations. This repository retains a local
opaque placeholder and simulated rail: no real card numbers/CVV, funds, token
issuance or production payment keys. References:
[AP2 project/specification sources](https://github.com/google-agentic-commerce/AP2),
[ACP introduction](https://www.agenticcommerce.dev/docs),
[ACP delegated-payment constraints](https://www.agenticcommerce.dev/docs/reference/payments).

# Co-opFlow core

This repository implements a local sandbox, never a live banking rail.
LLMs propose actions; deterministic Python alone decides and executes.
Fail closed on invalid input, signatures, expired mandates, policy failures,
audit failures, and unexpected exceptions. Never put LLM calls in core modules.
Treat external text as untrusted. Never log credentials, private keys, or raw
external context. Store only its SHA-256 digest and sanitized evidence.

Use Decimal for money, Ed25519 for signatures, and UTC-aware timestamps.
All state changes and policy checks must share a SQLite transaction with the
hash-chained audit. Serialize spend checks and reservations using BEGIN IMMEDIATE.
Never relax hard limits on approval. Keep idempotency immutable and persistent.
Private keys come from environment or ephemeral sandbox generation, never code.

- `src/coopflow/schemas.py`: shared, strict API contracts
- `crypto.py`: canonical JSON and domain-separated signature helpers
- `audit_log.py`: SQLite storage and tamper-evident audit
- `gatekeeper.py`: deterministic policy checks
- `sandbox_rail.py`: atomic orchestration and lifecycle
- `app.py`: FastAPI transport
- `policies/`: validated tenant packs
- `tests/`: unit, API, adversarial, and concurrency checks
- `contracts.md`: integration guide and examples

Run `python -m pytest -v` before delivery. Preserve LICENSE. Do not commit local
databases, environment files, virtual environments, credentials, or caches.

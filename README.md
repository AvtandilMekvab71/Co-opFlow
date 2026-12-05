# Co-opFlow v1 core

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

This v1 service is for local, single-tenant sandbox use. A production deployment
needs authenticated tenant/principal routing, protected mandate issuance and
refund/dispute endpoints, key custody/rotation, and an externally anchored audit
head. The mandate creation endpoint intentionally issues test mandates.

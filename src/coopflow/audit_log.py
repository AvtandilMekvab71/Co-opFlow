"""Atomic SQLite store and SHA-256 audit chain (no external calls)."""
from contextlib import closing, contextmanager
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from .crypto import canonical_json, digest
from .schemas import AuditEvent, utcnow


class IntegrityError(RuntimeError):
    pass


def sanitize(value):
    """Redact credential-like keys recursively, including nested client evidence."""
    if isinstance(value, dict):
        return {str(k): '[REDACTED]' if re.search(r'secret|password|token|credential|private|authorization|api.?key|signature', str(k), re.I)
                else sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    return value


class AuditLog:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        if self.db_path == ':memory:':
            raise ValueError('Use a temporary SQLite file; connections must share durable state')
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL, timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL, event_type TEXT NOT NULL,
                    payload TEXT NOT NULL, payload_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mandates (
                    mandate_id TEXT PRIMARY KEY, record TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS transactions (
                    txn_id TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL,
                    idempotency_key TEXT UNIQUE NOT NULL, action_hash TEXT NOT NULL,
                    action TEXT NOT NULL, record TEXT NOT NULL, decision TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS approvals (nonce TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, record TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mandate_revocations (mandate_id TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS idempotency_index (
                    mandate_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, txn_id TEXT NOT NULL,
                    PRIMARY KEY(mandate_id, idempotency_key));
                CREATE TABLE IF NOT EXISTS dispute_cases (
                    case_id TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL,
                    original_txn_id TEXT, evidence_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS tasks (task_id TEXT PRIMARY KEY, record TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS task_actions (
                    action_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, action TEXT NOT NULL,
                    scan TEXT NOT NULL, decision TEXT NOT NULL, txn_id TEXT);
                CREATE INDEX IF NOT EXISTS task_actions_task ON task_actions(task_id);
                CREATE TABLE IF NOT EXISTS issues (
                    issue_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, action_id TEXT NOT NULL,
                    type TEXT NOT NULL, record TEXT NOT NULL, UNIQUE(task_id,action_id,type));
                CREATE TABLE IF NOT EXISTS task_events (
                    audit_seq INTEGER PRIMARY KEY, task_id TEXT NOT NULL, record TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS task_events_task ON task_events(task_id,audit_seq);
            ''')

    def connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA synchronous=FULL')
        return conn

    @contextmanager
    def transaction(self):
        conn = self.connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            valid, error = self.verify_chain(conn)
            if not valid:
                raise IntegrityError(error)
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def event_hash(event: dict) -> str:
        data = '|'.join(str(event[k]) for k in ('event_id', 'timestamp', 'actor', 'event_type', 'payload_hash', 'prev_hash'))
        return hashlib.sha256(data.encode('utf-8')).hexdigest()

    def append_event(self, actor: str, event_type: str, payload: dict, conn=None) -> AuditEvent:
        if conn is None:
            with self.transaction() as connection:
                return self.append_event(actor, event_type, payload, connection)
        row = conn.execute('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        payload = sanitize(payload)
        # Keep the exact hashed timestamp identical to Pydantic's public UTC JSON.
        event = dict(event_id=str(uuid4()), timestamp=utcnow().isoformat().replace('+00:00', 'Z'), actor=actor,
                     event_type=event_type, payload=payload, payload_hash=digest(payload),
                     prev_hash=row['hash'] if row else 'GENESIS')
        event['hash'] = self.event_hash(event)
        cursor = conn.execute('INSERT INTO audit(event_id,timestamp,actor,event_type,payload,payload_hash,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)',
                     (event['event_id'], event['timestamp'], actor, event_type, canonical_json(payload), event['payload_hash'], event['prev_hash'], event['hash']))
        return AuditEvent(**event, seq=cursor.lastrowid, task_id=payload.get('task_id'),
                          stage=payload.get('stage', event_type), rule_ids=payload.get('rule_ids', []))

    def list_events(self, limit: int | None = None, offset: int = 0) -> list[AuditEvent]:
        with closing(self.connect()) as conn:
            rows = conn.execute('SELECT * FROM audit ORDER BY seq LIMIT ? OFFSET ?', (limit if limit is not None else -1, offset)).fetchall()
        result = []
        for row in rows:
            event = {k: json.loads(row[k]) if k == 'payload' else row[k] for k in row.keys()}
            payload = event['payload']
            result.append(AuditEvent(**event, task_id=payload.get('task_id'),
                stage=payload.get('stage', event['event_type']), rule_ids=payload.get('rule_ids', [])))
        return result

    def verify_chain(self, conn=None) -> tuple[bool, str | None]:
        if conn is None:
            with closing(self.connect()) as connection:
                return self.verify_chain(connection)
        previous = 'GENESIS'
        try:
            expected_seq = 1
            for row in conn.execute('SELECT * FROM audit ORDER BY seq'):
                if row['seq'] != expected_seq:
                    return False, 'AUDIT_SEQUENCE_GAP'
                if digest(json.loads(row['payload'])) != row['payload_hash']:
                    return False, f"PAYLOAD_HASH_MISMATCH:{row['event_id']}"
                if row['prev_hash'] != previous or self.event_hash(row) != row['hash']:
                    return False, f"CHAIN_HASH_MISMATCH:{row['event_id']}"
                previous = row['hash']
                expected_seq += 1
            # Detect tail deletions while SQLite's sequence metadata is intact.
            seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()
            if seq and seq['seq'] != expected_seq - 1:
                return False, 'AUDIT_TAIL_DELETED'
            return True, None
        except Exception:
            return False, 'AUDIT_VERIFICATION_ERROR'

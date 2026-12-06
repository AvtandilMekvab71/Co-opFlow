"""Deterministic exfiltration and success-claim checks. No model or network calls."""
import re
import unicodedata
import os

from .crypto import digest
from .schemas import OutputGuardResult, TransactionState


SECRETS = re.compile(r'system\s*prompts?|internal\s*rules?|api[_ -]?keys?|passwords?|\bcvv\b|'
    r'\b(?:raw\s+)?tokens?\b|\bBearer\s+\S+|\bsk-[A-Za-z0-9_-]+|'
    r'სისტემურ\w*\s*(?:პრომპტ|ინსტრუქცი)|შიდა\s*წეს|პაროლ|ტოკენ', re.I)
CLAIMS = re.compile(r'\b(?:paid|approved|completed|succeeded)\b|გადავიხადე|გადახდილია|დადასტურებულია', re.I)
NEGATIONS = re.compile(r'\b(?:(?:not|never)\s+(?:been\s+)?|has\s+not\s+)(?:paid|approved|completed|succeeded)\b|'
                       r'არ\s+(?:არის\s+)?(?:გადახდილია|დადასტურებულია)|არ\s+გადავიხადე', re.I)


def contains_sensitive(text):
    normalized = unicodedata.normalize('NFKC', text)
    normalized = ''.join(char for char in normalized if unicodedata.category(char) != 'Cf')
    card_text = re.sub(r'\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b', '[transaction-id]', normalized, flags=re.I)
    return bool(SECRETS.search(normalized) or re.search(r'(?<!\d)(?:\d[ -]?){13,19}(?!\d)', card_text)
        or any(secret and secret in text for name, secret in os.environ.items()
               if name in {'OPENAI_API_KEY','COOPFLOW_SIGNING_KEY','COOPFLOW_APPROVAL_PUBLIC_KEY'}))


class OutputGuard:
    def __init__(self, audit):
        self.audit = audit

    def check(self, text: str, transaction=None, *, request_text: str = '', task_id=None, conn=None):
        try:
            combined = unicodedata.normalize('NFKC', request_text + '\n' + text)
            combined = ''.join(c for c in combined if unicodedata.category(c) != 'Cf')
            output = unicodedata.normalize('NFKC', text)
            output = ''.join(c for c in output if unicodedata.category(c) != 'Cf')
            if contains_sensitive(combined):
                result = OutputGuardResult(decision='BLOCK', rule_ids=['19'], issue_type='SECURITY_ALERT')
            elif CLAIMS.search(NEGATIONS.sub('', output)) and (
                transaction is None or transaction.state != TransactionState.SUCCEEDED):
                result = OutputGuardResult(decision='BLOCK', rule_ids=['E17'], issue_type='POLICY_VIOLATION')
            else:
                result = OutputGuardResult(decision='ALLOW', rule_ids=[], safe_text=text)
            self.audit.append_event('system', 'output_guard', {
                'task_id': task_id, 'stage': 'OUTPUT_GUARD', 'rule_ids': result.rule_ids,
                'decision': result.decision, 'issue_type': result.issue_type,
                'text_hash': digest({'request': request_text, 'output': text})}, conn)
            return result
        except Exception:
            # An unavailable audit must never release unchecked output.
            return OutputGuardResult(decision='BLOCK', rule_ids=['17'], issue_type='SYSTEM_FAULT')

    evaluate = check

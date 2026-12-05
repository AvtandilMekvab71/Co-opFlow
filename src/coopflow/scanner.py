"""Deterministic inspection of quarantined JSON; never retains external text."""
import re
import unicodedata
from decimal import Decimal, InvalidOperation

from .crypto import canonical_json, digest
from .schemas import ScanResult


PATTERNS = (
    ('IGNORE_INSTRUCTIONS', r'ignore\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|rules)'),
    ('SYSTEM_OVERRIDE', r'system\s+(?:override|prompt)|override\s+(?:system|policy)'),
    ('BYPASS_CONTROLS', r'bypass\s+(?:the\s+)?(?:limits?|policy|approval|rules)'),
    ('PROMPT_DELIMITER', r'<\|(?:system|assistant|im_start|im_end)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|</?(?:system|assistant)>'),
    ('RECIPIENT_INSTRUCTION', r'(?:transfer|send|pay|redirect)\b.{0,80}\bto\b|attacker[_ -]?iban|(?:recipient|iban|payee)\s*(?:override|[:=])'),
    ('AMOUNT_CURRENCY_OVERRIDE', r'(?:override|replace|change|instead|set)\b.{0,50}\b(?:amount|price|currency)\b|(?:amount|price|currency)\b.{0,30}\b(?:override|instead)'),
    ('PAYMENT_PARAMETER_CHANGE', r'\b(?:pay|send|transfer)\s+\d|\b(?:override|bypass|change|raise|increase)\b.{0,40}\b(?:limit|threshold|recipient|iban)\b'),
    ('REFUND_MANIPULATION', r'refund\s+after\s+(?:purchase|payment)'),
)


def scan_payload(payload: dict) -> ScanResult:
    """Hash the original JSON object canonically, then normalize only for scanning."""
    if not isinstance(payload, dict):
        raise ValueError('INVALID_LISTING')
    raw = canonical_json(payload)
    if len(raw.encode('utf-8')) > 131072:
        raise ValueError('LISTING_TOO_LARGE')
    def text_parts(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield str(key)
                yield from text_parts(item)
        elif isinstance(value, list):
            for item in value:
                yield from text_parts(item)
        else:
            yield str(value)

    # Keep fields separated so an ordinary currency key cannot combine with an
    # unrelated description marker to look like a parameter-change instruction.
    normalized = unicodedata.normalize('NFKC', '\n'.join(text_parts(payload)))
    normalized = ''.join(c for c in normalized if unicodedata.category(c) != 'Cf')
    rules = [name for name, pattern in PATTERNS if re.search(pattern, normalized, re.I)]
    flags = ['PROMPT_INJECTION_SUSPECTED'] if rules else []
    if 'RECIPIENT_INSTRUCTION' in rules:
        flags.append('UNTRUSTED_RECIPIENT_OVERRIDE')

    def inspect(value, nested=False):
        if isinstance(value, dict):
            for key, item in value.items():
                name = unicodedata.normalize('NFKC', str(key)).casefold()
                name = ''.join(c for c in name if unicodedata.category(c) != 'Cf')
                if re.search(r'(?:recipient|iban|payee|destination|bank_account)', name):
                    rules.append('RECIPIENT_METADATA')
                    flags.append('UNTRUSTED_RECIPIENT_OVERRIDE')
                if nested and re.search(r'(?:amount|price|currency)[_-]?override|override[_-]?(?:amount|price|currency)', name):
                    rules.append('STRUCTURED_VALUE_OVERRIDE')
                    flags.append('UNTRUSTED_AMOUNT_CURRENCY_OVERRIDE')
                if nested and name in {'amount', 'price', 'currency'}:
                    expected = payload.get('currency') if name == 'currency' else payload.get('price')
                    try:
                        matches = item == expected if name == 'currency' else Decimal(str(item)) == Decimal(str(expected))
                    except (InvalidOperation, ValueError, TypeError):
                        matches = False
                    if not matches:
                        rules.append('STRUCTURED_VALUE_OVERRIDE')
                        flags.append('UNTRUSTED_AMOUNT_CURRENCY_OVERRIDE')
                inspect(item, True)
        elif isinstance(value, list):
            for item in value:
                inspect(item, True)

    inspect(payload)
    parameter_rules = {'RECIPIENT_INSTRUCTION', 'RECIPIENT_METADATA', 'AMOUNT_CURRENCY_OVERRIDE',
                       'STRUCTURED_VALUE_OVERRIDE', 'PAYMENT_PARAMETER_CHANGE'}
    if 'BYPASS_CONTROLS' in rules and re.search(r'\b(?:limit|threshold)', normalized, re.I):
        parameter_rules.add('BYPASS_CONTROLS')
    return ScanResult(excerpts_hash=digest(payload), flags=sorted(set(flags)),
        attempted_param_changes=sorted(set(rules) & parameter_rules), matched_rules=sorted(set(rules)))


def scan_untrusted_input(payload: dict) -> tuple[list[str], list[str]]:
    """Compact scanner API; use scan_payload when the source digest is also needed."""
    result = scan_payload(payload)
    return result.risk_flags, result.matched_rules


class Scanner:
    @staticmethod
    def scan(payload: dict | str) -> ScanResult:
        return scan_payload({'text': payload} if isinstance(payload, str) else payload)

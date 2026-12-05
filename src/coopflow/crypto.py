"""Ed25519 helpers; callers keep private keys outside contracts and audit."""
import base64
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .schemas import Approval, Mandate, MandateTerms


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def digest(value) -> str:
    return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def action_digest(action) -> str:
    """Observational timestamps and ephemeral payment credentials are not intent."""
    body = action.model_dump(mode='json', exclude={'ts', 'payment_token'})
    if body.get('disclosure'):
        body['disclosure'].pop('ts', None)
    return digest(body)


def generate_keypair() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def public_key(private: str) -> str:
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private, validate=True))
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def signing_bytes(domain: str, value: dict) -> bytes:
    return (domain + ':' + canonical_json(value)).encode('utf-8')


def sign(domain: str, value: dict, private: str) -> str:
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private, validate=True))
    return base64.b64encode(key.sign(signing_bytes(domain, value))).decode()


def verify(domain: str, value: dict, signature: str, public: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public, validate=True))
        key.verify(base64.b64decode(signature, validate=True), signing_bytes(domain, value))
        return True
    except Exception:
        return False


def sign_mandate(terms: MandateTerms, private: str) -> Mandate:
    body = terms.model_dump(mode='json')
    return Mandate(**body, signature=sign('coopflow.mandate.v1', body, private))


def verify_mandate(mandate: Mandate, public: str) -> bool:
    return verify('coopflow.mandate.v1', mandate.model_dump(mode='json', exclude={'signature'}), mandate.signature, public)


def sign_approval(body: dict, private: str) -> Approval:
    unsigned = Approval(**body, signature='placeholder').model_dump(mode='json', exclude={'signature'})
    return Approval(**unsigned, signature=sign('coopflow.approval.v1', unsigned, private))


def verify_approval(approval: Approval, public: str) -> bool:
    return verify('coopflow.approval.v1', approval.model_dump(mode='json', exclude={'signature'}), approval.signature, public)

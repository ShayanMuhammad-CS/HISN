"""RSA-PSS/SHA-256 public-key validation, fingerprinting, and verification helpers.

Production code never generates, accepts, logs, or stores private keys.
"""

import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from app.core.exceptions import ValidationError

MIN_RSA_MODULUS_BITS = 2048
RSA_PSS_SALT_LENGTH = 32

_SPKI_HEADER = b"-----BEGIN PUBLIC KEY-----"
_SPKI_FOOTER = b"-----END PUBLIC KEY-----"


def _ensure_valid_rsa_public_key(key: object) -> RSAPublicKey:
    if not isinstance(key, RSAPublicKey):
        raise ValidationError("Public key must be an RSA public key.")
    if key.key_size < MIN_RSA_MODULUS_BITS:
        raise ValidationError(f"RSA public key must be at least {MIN_RSA_MODULUS_BITS} bits.")
    return key


def load_rsa_public_key_pem(pem_data: str | bytes) -> RSAPublicKey:
    """Load and validate an RSA (>=2048-bit) SubjectPublicKeyInfo PEM public key.

    Rejects malformed PEM, private keys, non-RSA keys, and keys below 2048 bits.
    Never embeds key material in exception messages.
    """
    if isinstance(pem_data, str):
        pem_bytes = pem_data.encode("utf-8")
    elif isinstance(pem_data, bytes):
        pem_bytes = pem_data
    else:
        raise TypeError("pem_data must be str or bytes.")

    stripped = pem_bytes.strip()
    if not stripped:
        raise ValidationError("PEM public key must not be empty.")
    if b"PRIVATE KEY" in stripped:
        raise ValidationError("Private keys are not accepted; provide a public key only.")
    if not (stripped.startswith(_SPKI_HEADER) and stripped.endswith(_SPKI_FOOTER)):
        raise ValidationError("Public key must use PEM SubjectPublicKeyInfo format.")
    if stripped.count(_SPKI_HEADER) != 1 or stripped.count(_SPKI_FOOTER) != 1:
        raise ValidationError("PEM input must contain exactly one SubjectPublicKeyInfo block.")

    try:
        loaded = serialization.load_pem_public_key(stripped)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValidationError("Invalid PEM SubjectPublicKeyInfo public key.") from exc

    return _ensure_valid_rsa_public_key(loaded)


def _coerce_public_key(public_key: RSAPublicKey | str | bytes) -> RSAPublicKey:
    if isinstance(public_key, RSAPublicKey):
        return _ensure_valid_rsa_public_key(public_key)
    return load_rsa_public_key_pem(public_key)


def public_key_fingerprint_sha256(public_key: RSAPublicKey | str | bytes) -> str:
    """Return lowercase 64-char hex SHA-256 fingerprint over canonical DER SubjectPublicKeyInfo."""
    key = _coerce_public_key(public_key)
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def verify_rsa_pss_signature(
    public_key: RSAPublicKey | str | bytes,
    payload: bytes,
    signature: bytes,
) -> bool:
    """Verify an RSA-PSS (SHA-256, MGF1-SHA-256, salt_length=32) signature.

    Matches Web Crypto API ``RSA-PSS`` with ``SHA-256`` and ``saltLength: 32``.
    Returns ``False`` for invalid signatures instead of raising.
    """
    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes.")
    if not isinstance(signature, bytes):
        raise TypeError("signature must be bytes.")
    if not signature:
        return False

    key = _coerce_public_key(public_key)
    try:
        key.verify(
            signature,
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=RSA_PSS_SALT_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return False
    return True

"""AES-256-GCM ticket sealing and unsealing primitives for HISN.

Provides low-level authenticated encryption only (no AS, TGS, or DB logic).
Uses 32-byte keys, 96-bit nonces, canonical JSON headers with ``kid``, and
authenticated additional data (AAD) via ``cryptography``'s ``AESGCM``.

Envelope format:
    ``<b64url(canonical_header_json)>.<b64url(nonce_12B)>.<b64url(ciphertext_and_tag)>``

All three segments use strict, canonical, unpadded Base64URL encoding.
The encoded header segment is always authenticated via AAD (and framed with
``.`` before any caller-supplied AAD bytes).
"""

import base64
import binascii
import hmac
import json
import os
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.exceptions import AuthenticationError

AES_256_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
TICKET_ALGORITHM = "A256GCM"
TICKET_ENVELOPE_VERSION = 1

_HEADER_KEYS = frozenset({"v", "alg", "kid", "typ"})
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True, slots=True)
class SealedTicketHeader:
    """Validated metadata header carried by a sealed ticket envelope."""

    v: int
    alg: str
    kid: str
    typ: str


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(segment: str) -> bytes:
    if not segment or not _UNPADDED_B64URL_RE.fullmatch(segment):
        raise AuthenticationError("Malformed ticket envelope encoding.")
    padded = segment + ("=" * (-len(segment) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise AuthenticationError("Malformed ticket envelope encoding.") from exc
    if _b64url_encode(decoded) != segment:
        raise AuthenticationError("Malformed ticket envelope encoding.")
    return decoded


def _validate_key(key: object) -> bytes:
    if not isinstance(key, bytes):
        raise TypeError("key must be bytes.")
    if len(key) != AES_256_KEY_BYTES:
        raise ValueError(f"key must be exactly {AES_256_KEY_BYTES} bytes for AES-256-GCM.")
    return key


def _validate_nonce(nonce: object) -> bytes:
    if not isinstance(nonce, bytes):
        raise TypeError("nonce must be bytes.")
    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError(f"nonce must be exactly {GCM_NONCE_BYTES} bytes (96 bits).")
    return nonce


def _validate_header_label(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")
    if not value or any(ch.isspace() for ch in value):
        raise ValueError(f"{field_name} must be non-empty and contain no whitespace.")
    return value


def _build_effective_aad(header_b64: str, aad: bytes) -> bytes:
    header_bytes = header_b64.encode("ascii")
    if not aad:
        return header_bytes
    # '.' cannot appear in strict Base64URL header_b64, so framing is unambiguous.
    return header_bytes + b"." + aad


def _parse_envelope(token: object) -> tuple[SealedTicketHeader, str, bytes, bytes]:
    if not isinstance(token, str):
        raise TypeError("token must be a string.")
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed ticket envelope structure.")

    header_b64, nonce_b64, ct_b64 = parts
    header_bytes = _b64url_decode_strict(header_b64)
    nonce = _b64url_decode_strict(nonce_b64)
    ciphertext = _b64url_decode_strict(ct_b64)

    if len(nonce) != GCM_NONCE_BYTES:
        raise AuthenticationError("Invalid ticket nonce length.")
    if len(ciphertext) < GCM_TAG_BYTES:
        raise AuthenticationError("Invalid ticket ciphertext length.")

    try:
        parsed = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthenticationError("Malformed ticket header.") from exc

    if not isinstance(parsed, dict) or frozenset(parsed.keys()) != _HEADER_KEYS:
        raise AuthenticationError("Malformed ticket header fields.")

    v = parsed["v"]
    alg = parsed["alg"]
    kid = parsed["kid"]
    typ = parsed["typ"]

    if isinstance(v, bool) or v != TICKET_ENVELOPE_VERSION:
        raise AuthenticationError("Unsupported ticket envelope version.")
    if alg != TICKET_ALGORITHM:
        raise AuthenticationError("Unsupported ticket algorithm.")
    if not isinstance(kid, str) or not kid or any(ch.isspace() for ch in kid):
        raise AuthenticationError("Invalid ticket key identifier.")
    if not isinstance(typ, str) or not typ or any(ch.isspace() for ch in typ):
        raise AuthenticationError("Invalid ticket type.")

    canonical_header = json.dumps(
        {"alg": alg, "kid": kid, "typ": typ, "v": v},
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    if header_bytes != canonical_header:
        raise AuthenticationError("Non-canonical ticket header.")

    header = SealedTicketHeader(v=v, alg=alg, kid=kid, typ=typ)
    return header, header_b64, nonce, ciphertext


def seal_ticket(
    key: bytes,
    *,
    kid: str,
    ticket_type: str,
    plaintext: bytes,
    aad: bytes = b"",
    nonce: bytes | None = None,
) -> str:
    """Seal plaintext bytes into an AES-256-GCM ticket envelope."""
    valid_key = _validate_key(key)
    valid_kid = _validate_header_label(kid, "kid")
    valid_type = _validate_header_label(ticket_type, "ticket_type")
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes.")
    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes.")
    valid_nonce = os.urandom(GCM_NONCE_BYTES) if nonce is None else _validate_nonce(nonce)

    header_json = json.dumps(
        {
            "alg": TICKET_ALGORITHM,
            "kid": valid_kid,
            "typ": valid_type,
            "v": TICKET_ENVELOPE_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    header_b64 = _b64url_encode(header_json)
    effective_aad = _build_effective_aad(header_b64, aad)
    ciphertext = AESGCM(valid_key).encrypt(valid_nonce, plaintext, effective_aad)

    return f"{header_b64}.{_b64url_encode(valid_nonce)}.{_b64url_encode(ciphertext)}"


def parse_ticket_header(token: str) -> SealedTicketHeader:
    """Parse and strictly validate a sealed ticket envelope header."""
    header, _, _, _ = _parse_envelope(token)
    return header


def unseal_ticket(
    token: str,
    key: bytes,
    *,
    expected_kid: str | None = None,
    expected_ticket_type: str | None = None,
    aad: bytes = b"",
) -> bytes:
    """Verify and decrypt an AES-256-GCM ticket envelope.

    Raises ``AuthenticationError`` on malformed envelopes, header mismatches,
    wrong keys, tampered ciphertext/nonce, or modified AAD. Never returns
    plaintext unless the GCM authentication tag verifies.
    """
    valid_key = _validate_key(key)
    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes.")

    header, header_b64, nonce, ciphertext = _parse_envelope(token)

    if expected_kid is not None and not hmac.compare_digest(
        header.kid.encode("utf-8"), expected_kid.encode("utf-8")
    ):
        raise AuthenticationError("Ticket key identifier mismatch.")
    if expected_ticket_type is not None and not hmac.compare_digest(
        header.typ.encode("utf-8"), expected_ticket_type.encode("utf-8")
    ):
        raise AuthenticationError("Ticket type mismatch.")

    effective_aad = _build_effective_aad(header_b64, aad)
    try:
        return AESGCM(valid_key).decrypt(nonce, ciphertext, effective_aad)
    except InvalidTag as exc:
        raise AuthenticationError("Invalid or tampered ticket.") from exc

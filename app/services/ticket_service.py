"""Simplified Kerberos-style AS/TGS ticket service for HISN.

Educational prototype only — NOT a complete RFC 4120 Kerberos implementation.
Handles TGT and service-ticket issuance, validation, expiry, revocation,
authenticator replay prevention, and SHA-256 session-key hashing.
Raw session keys are never persisted in the database.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.clock import ensure_utc, format_utc_iso, utc_now
from app.core.config import Settings
from app.core.exceptions import AuthenticationError
from app.core.tickets import seal_ticket, unseal_ticket
from app.models.auth_ticket import AuthTicket, TicketAuthenticatorNonce, TicketType
from app.models.user import User

SESSION_KEY_BYTES = 32
_MAX_SERVICE_NAME_LEN = 64
_MAX_NONCE_LEN = 64
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_EXPECTED_PAYLOAD_KEYS = frozenset({"jti", "sub", "role", "typ", "svc", "iat", "exp", "sk"})


@dataclass(frozen=True, slots=True)
class IssuedTicket:
    """Ticket issuance result returned to the caller."""

    token: str
    jti: str
    user_id: int
    ticket_type: TicketType
    service_name: str | None
    issued_at: datetime
    expires_at: datetime
    session_key_b64: str


@dataclass(frozen=True, slots=True)
class ValidatedTicket:
    """Validated ticket claims resolved against server DB state."""

    jti: str
    user_id: int
    role: str
    ticket_type: TicketType
    service_name: str | None
    parent_tgt_jti: str | None
    issued_at: datetime
    expires_at: datetime
    session_key: bytes


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(value: str) -> bytes:
    if not value or not _UNPADDED_B64URL_RE.fullmatch(value):
        raise AuthenticationError("Malformed ticket session key encoding.")
    padded = value + ("=" * (-len(value) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise AuthenticationError("Malformed ticket session key encoding.") from exc
    if _b64url_encode(decoded) != value:
        raise AuthenticationError("Malformed ticket session key encoding.")
    return decoded


def _hash_session_key(session_key: bytes) -> str:
    return hashlib.sha256(session_key).hexdigest()


def _as_utc(value: datetime) -> datetime:
    """Normalize DB-loaded datetimes to UTC (SQLite drops tzinfo on read)."""
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _tgt_aad() -> bytes:
    return b"type:TGT"


def _service_aad(service_name: str) -> bytes:
    return f"type:SERVICE:svc:{service_name}".encode()


def _validate_service_name(service_name: object) -> str:
    if not isinstance(service_name, str):
        raise TypeError("service_name must be a string.")
    if (
        not service_name
        or len(service_name) > _MAX_SERVICE_NAME_LEN
        or any(ch.isspace() for ch in service_name)
    ):
        raise ValueError("service_name must be non-empty, <= 64 chars, and contain no whitespace.")
    return service_name


def _validate_nonce_format(nonce_b64: object) -> str:
    if not isinstance(nonce_b64, str):
        raise AuthenticationError("Authenticator nonce must be a string.")
    if (
        not nonce_b64
        or len(nonce_b64) > _MAX_NONCE_LEN
        or not _UNPADDED_B64URL_RE.fullmatch(nonce_b64)
    ):
        raise AuthenticationError("Authenticator nonce must be unpadded Base64URL (<= 64 chars).")
    return nonce_b64


def _decode_payload(plaintext: bytes, expected_type: TicketType) -> dict[str, object]:
    try:
        parsed = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthenticationError("Malformed ticket payload.") from exc

    if not isinstance(parsed, dict) or frozenset(parsed.keys()) != _EXPECTED_PAYLOAD_KEYS:
        raise AuthenticationError("Malformed ticket payload fields.")

    if parsed["typ"] != expected_type.value:
        raise AuthenticationError("Ticket type claim mismatch.")

    return parsed


class TicketService:
    """Issues, validates, and revokes simplified Kerberos-style tickets."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._clock = clock

    def _now(self) -> datetime:
        return ensure_utc(self._clock()).replace(microsecond=0)

    def _consume_authenticator(
        self,
        db: Session,
        *,
        ticket: AuthTicket,
        authenticator_timestamp: datetime,
        authenticator_nonce: str,
        now: datetime,
    ) -> None:
        try:
            ts_utc = ensure_utc(authenticator_timestamp)
        except (TypeError, ValueError) as exc:
            raise AuthenticationError("Authenticator timestamp must be timezone-aware.") from exc

        skew = abs((ts_utc - now).total_seconds())
        if skew > self._settings.clock_skew_tolerance_seconds:
            raise AuthenticationError("Authenticator timestamp outside allowed clock skew.")

        nonce = _validate_nonce_format(authenticator_nonce)
        record = TicketAuthenticatorNonce(
            ticket_jti=ticket.jti,
            nonce_b64=nonce,
            expires_at=ticket.expires_at,
            created_at=now,
        )
        try:
            # SAVEPOINT keeps the caller's outer session usable on replay IntegrityError.
            with db.begin_nested():
                db.add(record)
                db.flush()
        except IntegrityError as exc:
            raise AuthenticationError("Ticket authenticator replay detected.") from exc

    def _build_and_seal(
        self,
        *,
        jti: str,
        user: User,
        ticket_type: TicketType,
        service_name: str | None,
        issued_at: datetime,
        expires_at: datetime,
        session_key: bytes,
        seal_key: bytes,
        kid: str,
        aad: bytes,
    ) -> IssuedTicket:
        session_key_b64 = _b64url_encode(session_key)
        payload = json.dumps(
            {
                "exp": format_utc_iso(expires_at),
                "iat": format_utc_iso(issued_at),
                "jti": jti,
                "role": user.role.value,
                "sk": session_key_b64,
                "sub": user.id,
                "svc": service_name,
                "typ": ticket_type.value,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

        token = seal_ticket(
            seal_key,
            kid=kid,
            ticket_type=ticket_type.value,
            plaintext=payload,
            aad=aad,
        )
        return IssuedTicket(
            token=token,
            jti=jti,
            user_id=user.id,
            ticket_type=ticket_type,
            service_name=service_name,
            issued_at=issued_at,
            expires_at=expires_at,
            session_key_b64=session_key_b64,
        )

    def _verify_ticket_row(
        self,
        db: Session,
        *,
        claims: dict[str, object],
        expected_type: TicketType,
        expected_service_name: str | None,
        now: datetime,
    ) -> tuple[AuthTicket, User, bytes]:
        jti = claims["jti"]
        sub = claims["sub"]
        sk_b64 = claims["sk"]

        if not isinstance(jti, str) or isinstance(sub, bool) or not isinstance(sub, int):
            raise AuthenticationError("Invalid ticket claims.")
        if not isinstance(sk_b64, str):
            raise AuthenticationError("Invalid ticket session key claim.")
        if claims["svc"] != expected_service_name:
            raise AuthenticationError("Ticket service mismatch.")

        session_key = _b64url_decode_strict(sk_b64)
        if len(session_key) != SESSION_KEY_BYTES:
            raise AuthenticationError("Invalid ticket session key length.")

        ticket = db.get(AuthTicket, jti)
        if ticket is None:
            raise AuthenticationError("Ticket not recognized.")
        if ticket.ticket_type is not expected_type:
            raise AuthenticationError("Ticket type mismatch.")
        if ticket.user_id != sub:
            raise AuthenticationError("Ticket subject mismatch.")
        if ticket.service_name != expected_service_name:
            raise AuthenticationError("Ticket service mismatch.")
        if ticket.revoked_at is not None:
            raise AuthenticationError("Ticket has been revoked.")
        if now >= _as_utc(ticket.expires_at):
            raise AuthenticationError("Ticket has expired.")

        expected_hash = _hash_session_key(session_key)
        if not hmac.compare_digest(ticket.session_key_hash, expected_hash):
            raise AuthenticationError("Ticket session key verification failed.")

        user = db.get(User, ticket.user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("User account is inactive or missing.")

        if ticket.parent_tgt_jti is not None:
            parent_tgt = db.get(AuthTicket, ticket.parent_tgt_jti)
            if (
                parent_tgt is None
                or parent_tgt.revoked_at is not None
                or now >= _as_utc(parent_tgt.expires_at)
            ):
                raise AuthenticationError("Parent TGT is revoked or expired.")

        return ticket, user, session_key

    def issue_tgt(self, db: Session, *, user: User) -> IssuedTicket:
        """Issue an 8-hour (default) Ticket-Granting Ticket for an active user."""
        if not user.is_active:
            raise AuthenticationError("User account is inactive.")

        now = self._now()
        expires_at = now + timedelta(seconds=self._settings.tgt_ttl_seconds)
        jti = str(uuid.uuid4())
        session_key = os.urandom(SESSION_KEY_BYTES)
        as_key = self._settings.get_as_ticket_key_bytes()

        row = AuthTicket(
            jti=jti,
            user_id=user.id,
            ticket_type=TicketType.TGT,
            service_name=None,
            parent_tgt_jti=None,
            session_key_hash=_hash_session_key(session_key),
            issued_at=now,
            expires_at=expires_at,
        )
        db.add(row)
        db.flush()

        return self._build_and_seal(
            jti=jti,
            user=user,
            ticket_type=TicketType.TGT,
            service_name=None,
            issued_at=now,
            expires_at=expires_at,
            session_key=session_key,
            seal_key=as_key,
            kid=self._settings.as_ticket_key_id,
            aad=_tgt_aad(),
        )

    def validate_tgt(self, db: Session, *, tgt_token: str) -> ValidatedTicket:
        """Unseal and validate a TGT against DB state, expiry, and revocation."""
        as_key = self._settings.get_as_ticket_key_bytes()
        plaintext = unseal_ticket(
            tgt_token,
            as_key,
            expected_kid=self._settings.as_ticket_key_id,
            expected_ticket_type=TicketType.TGT.value,
            aad=_tgt_aad(),
        )
        claims = _decode_payload(plaintext, TicketType.TGT)
        now = self._now()
        ticket, user, session_key = self._verify_ticket_row(
            db,
            claims=claims,
            expected_type=TicketType.TGT,
            expected_service_name=None,
            now=now,
        )
        return ValidatedTicket(
            jti=ticket.jti,
            user_id=user.id,
            role=user.role.value,
            ticket_type=ticket.ticket_type,
            service_name=None,
            parent_tgt_jti=None,
            issued_at=_as_utc(ticket.issued_at),
            expires_at=_as_utc(ticket.expires_at),
            session_key=session_key,
        )

    def issue_service_ticket(
        self,
        db: Session,
        *,
        tgt_token: str,
        service_name: str,
        authenticator_timestamp: datetime,
        authenticator_nonce: str,
    ) -> IssuedTicket:
        """Exchange a valid TGT + fresh authenticator for a short-lived service ticket."""
        valid_service = _validate_service_name(service_name)
        now = self._now()

        as_key = self._settings.get_as_ticket_key_bytes()
        plaintext = unseal_ticket(
            tgt_token,
            as_key,
            expected_kid=self._settings.as_ticket_key_id,
            expected_ticket_type=TicketType.TGT.value,
            aad=_tgt_aad(),
        )
        claims = _decode_payload(plaintext, TicketType.TGT)
        tgt, user, _ = self._verify_ticket_row(
            db,
            claims=claims,
            expected_type=TicketType.TGT,
            expected_service_name=None,
            now=now,
        )
        self._consume_authenticator(
            db,
            ticket=tgt,
            authenticator_timestamp=authenticator_timestamp,
            authenticator_nonce=authenticator_nonce,
            now=now,
        )

        # Service ticket cannot outlive its parent TGT.
        requested_exp = now + timedelta(seconds=self._settings.service_ticket_ttl_seconds)
        expires_at = min(requested_exp, _as_utc(tgt.expires_at))
        jti = str(uuid.uuid4())
        session_key = os.urandom(SESSION_KEY_BYTES)
        svc_key = self._settings.get_service_ticket_key_bytes()

        row = AuthTicket(
            jti=jti,
            user_id=user.id,
            ticket_type=TicketType.SERVICE,
            service_name=valid_service,
            parent_tgt_jti=tgt.jti,
            session_key_hash=_hash_session_key(session_key),
            issued_at=now,
            expires_at=expires_at,
        )
        db.add(row)
        db.flush()

        return self._build_and_seal(
            jti=jti,
            user=user,
            ticket_type=TicketType.SERVICE,
            service_name=valid_service,
            issued_at=now,
            expires_at=expires_at,
            session_key=session_key,
            seal_key=svc_key,
            kid=self._settings.service_ticket_key_id,
            aad=_service_aad(valid_service),
        )

    def validate_service_ticket(
        self,
        db: Session,
        *,
        service_token: str,
        service_name: str,
        authenticator_timestamp: datetime,
        authenticator_nonce: str,
    ) -> ValidatedTicket:
        """Unseal and validate a service ticket + fresh unique authenticator."""
        valid_service = _validate_service_name(service_name)
        now = self._now()

        svc_key = self._settings.get_service_ticket_key_bytes()
        plaintext = unseal_ticket(
            service_token,
            svc_key,
            expected_kid=self._settings.service_ticket_key_id,
            expected_ticket_type=TicketType.SERVICE.value,
            aad=_service_aad(valid_service),
        )
        claims = _decode_payload(plaintext, TicketType.SERVICE)
        ticket, user, session_key = self._verify_ticket_row(
            db,
            claims=claims,
            expected_type=TicketType.SERVICE,
            expected_service_name=valid_service,
            now=now,
        )
        self._consume_authenticator(
            db,
            ticket=ticket,
            authenticator_timestamp=authenticator_timestamp,
            authenticator_nonce=authenticator_nonce,
            now=now,
        )
        return ValidatedTicket(
            jti=ticket.jti,
            user_id=user.id,
            role=user.role.value,
            ticket_type=ticket.ticket_type,
            service_name=ticket.service_name,
            parent_tgt_jti=ticket.parent_tgt_jti,
            issued_at=_as_utc(ticket.issued_at),
            expires_at=_as_utc(ticket.expires_at),
            session_key=session_key,
        )

    def revoke_ticket(
        self,
        db: Session,
        *,
        jti: str,
        revoke_children: bool = True,
    ) -> AuthTicket:
        """Revoke a ticket by JTI (and optionally cascade revocation to child service tickets)."""
        ticket = db.get(AuthTicket, jti)
        if ticket is None:
            raise AuthenticationError("Ticket not found.")

        now = self._now()
        if ticket.revoked_at is None:
            ticket.revoked_at = now

        if revoke_children and ticket.ticket_type is TicketType.TGT:
            children = db.scalars(
                select(AuthTicket).where(
                    AuthTicket.parent_tgt_jti == ticket.jti,
                    AuthTicket.revoked_at.is_(None),
                )
            ).all()
            for child in children:
                child.revoked_at = now

        db.flush()
        return ticket

    def prune_expired_nonces(self, db: Session) -> int:
        """Delete authenticator nonce records whose expiry time has passed."""
        now = self._now()
        result = db.execute(
            delete(TicketAuthenticatorNonce).where(TicketAuthenticatorNonce.expires_at <= now)
        )
        db.flush()
        return int(result.rowcount or 0)

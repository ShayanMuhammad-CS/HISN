"""Public-key lifecycle endpoints (public keys only; never private keys)."""

from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_key_service, require_roles
from app.models.public_key import PublicKey
from app.models.user import User, UserRole
from app.schemas.keys import (
    PublicKeyResponse,
    RegisterKeyRequest,
    ReplaceKeyRequest,
    ReplaceKeyResponse,
    RevokeKeyRequest,
    RevokeKeyResponse,
)
from app.services.key_service import KeyService

router = APIRouter(prefix="/api/keys", tags=["keys"])


@router.post("", response_model=PublicKeyResponse, status_code=status.HTTP_201_CREATED)
def register_key(
    body: RegisterKeyRequest,
    db: Annotated[Session, Depends(get_db)],
    key_service: Annotated[KeyService, Depends(get_key_service)],
    current_user: Annotated[User, Depends(require_roles(UserRole.CUSTOMER))],
) -> PublicKeyResponse:
    """Register the authenticated customer's RSA (>=2048-bit) SPKI public key."""
    record = key_service.register_public_key(db, user=current_user, key_pem=body.key_pem)
    db.commit()
    return PublicKeyResponse.model_validate(record)


@router.get("", response_model=list[PublicKeyResponse])
def list_keys(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.CUSTOMER, UserRole.SECURITY_ADMIN)),
    ],
) -> list[PublicKeyResponse]:
    """List own public keys (Customer) or all registered keys (Security Admin)."""
    stmt = select(PublicKey).order_by(PublicKey.id.asc())
    if current_user.role is UserRole.CUSTOMER:
        stmt = stmt.where(PublicKey.user_id == current_user.id)
    keys = db.scalars(stmt).all()
    return [PublicKeyResponse.model_validate(k) for k in keys]


@router.post("/{key_id}/replace", response_model=ReplaceKeyResponse)
def replace_key(
    key_id: int,
    body: ReplaceKeyRequest,
    db: Annotated[Session, Depends(get_db)],
    key_service: Annotated[KeyService, Depends(get_key_service)],
    admin: Annotated[User, Depends(require_roles(UserRole.SECURITY_ADMIN))],
) -> ReplaceKeyResponse:
    """Replace an active customer public key and block pending APPROVED transactions."""
    old_key, new_key, blocked_ids = key_service.replace_public_key(
        db,
        old_key_id=key_id,
        new_key_pem=body.new_key_pem,
        actor=admin,
        reason=body.reason,
    )
    db.commit()
    return ReplaceKeyResponse(
        old_key=PublicKeyResponse.model_validate(old_key),
        new_key=PublicKeyResponse.model_validate(new_key),
        blocked_transaction_ids=blocked_ids,
    )


@router.post("/{key_id}/revoke", response_model=RevokeKeyResponse)
def revoke_key(
    key_id: int,
    body: RevokeKeyRequest,
    db: Annotated[Session, Depends(get_db)],
    key_service: Annotated[KeyService, Depends(get_key_service)],
    admin: Annotated[User, Depends(require_roles(UserRole.SECURITY_ADMIN))],
) -> RevokeKeyResponse:
    """Revoke a customer public key and block pending APPROVED transactions."""
    key, blocked_ids = key_service.revoke_public_key(
        db,
        key_id=key_id,
        actor=admin,
        reason=body.reason,
    )
    db.commit()
    return RevokeKeyResponse(
        key=PublicKeyResponse.model_validate(key),
        blocked_transaction_ids=blocked_ids,
    )

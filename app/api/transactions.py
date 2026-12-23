"""Transaction lifecycle endpoints delegating to TransactionService."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_transaction_service, require_roles
from app.core.exceptions import AuthorizationError
from app.models.transaction import Transaction
from app.models.user import User, UserRole
from app.schemas.transactions import (
    ApproveTransactionRequest,
    ChallengeResponse,
    CreateTransactionRequest,
    ExecutionResponse,
    RejectTransactionRequest,
    TransactionResponse,
)
from app.services.transaction_service import TransactionService

router = APIRouter(prefix="/api/transactions", tags=["transactions"])


@router.post("", response_model=TransactionResponse, status_code=status.HTTP_201_CREATED)
def create_transaction(
    body: CreateTransactionRequest,
    db: Annotated[Session, Depends(get_db)],
    tx_service: Annotated[TransactionService, Depends(get_transaction_service)],
    customer: Annotated[User, Depends(require_roles(UserRole.CUSTOMER))],
) -> TransactionResponse:
    """Create a DRAFT PKR transfer owned by the authenticated customer."""
    tx = tx_service.create_draft(
        db,
        customer=customer,
        sender_account_id=body.sender_account_id,
        recipient_account_id=body.recipient_account_id,
        amount=body.amount,
    )
    db.commit()
    return TransactionResponse.model_validate(tx)


@router.get("", response_model=list[TransactionResponse])
def list_transactions(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.CUSTOMER, UserRole.BANK_OFFICER)),
    ],
) -> list[TransactionResponse]:
    """List own transactions (Customer) or all transactions (Bank Officer)."""
    stmt = select(Transaction).order_by(Transaction.created_at.desc())
    if current_user.role is UserRole.CUSTOMER:
        stmt = stmt.where(Transaction.customer_id == current_user.id)
    rows = db.scalars(stmt).all()
    return [TransactionResponse.model_validate(tx) for tx in rows]


@router.get("/{transaction_id}", response_model=TransactionResponse)
def get_transaction(
    transaction_id: str,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.CUSTOMER, UserRole.BANK_OFFICER)),
    ],
) -> TransactionResponse:
    """Return one transaction if owned by the Customer or viewed by a Bank Officer."""
    tx = db.get(Transaction, transaction_id)
    if tx is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transaction not found.")
    if current_user.role is UserRole.CUSTOMER and tx.customer_id != current_user.id:
        raise AuthorizationError("Customer does not own this transaction.")
    return TransactionResponse.model_validate(tx)


@router.post("/{transaction_id}/challenge", response_model=ChallengeResponse)
def issue_challenge(
    transaction_id: str,
    db: Annotated[Session, Depends(get_db)],
    tx_service: Annotated[TransactionService, Depends(get_transaction_service)],
    customer: Annotated[User, Depends(require_roles(UserRole.CUSTOMER))],
) -> ChallengeResponse:
    """Issue a one-time approval challenge and canonical payload for client signing."""
    pkg = tx_service.issue_approval_challenge(
        db,
        customer=customer,
        transaction_id=transaction_id,
    )
    db.commit()
    return ChallengeResponse(
        challenge_id=pkg.challenge_id,
        transaction_id=pkg.transaction_id,
        nonce_b64=pkg.nonce_b64,
        expires_at=pkg.expires_at,
        canonical_payload_json=pkg.canonical_payload.decode("utf-8"),
        canonical_payload=pkg.canonical_payload_dict,
    )


@router.post("/{transaction_id}/approve", response_model=TransactionResponse)
def approve_transaction(
    transaction_id: str,
    body: ApproveTransactionRequest,
    db: Annotated[Session, Depends(get_db)],
    tx_service: Annotated[TransactionService, Depends(get_transaction_service)],
    customer: Annotated[User, Depends(require_roles(UserRole.CUSTOMER))],
) -> TransactionResponse:
    """Verify client-side RSA-PSS signature and transition transaction to APPROVED."""
    tx = tx_service.approve_transaction(
        db,
        customer=customer,
        transaction_id=transaction_id,
        challenge_id=body.challenge_id,
        key_id=body.key_id,
        signature_b64=body.signature_b64,
    )
    db.commit()
    return TransactionResponse.model_validate(tx)


@router.post("/{transaction_id}/execute", response_model=ExecutionResponse)
def execute_transaction(
    transaction_id: str,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    tx_service: Annotated[TransactionService, Depends(get_transaction_service)],
    officer: Annotated[User, Depends(require_roles(UserRole.BANK_OFFICER))],
) -> ExecutionResponse:
    """Trigger authoritative final verification and atomic PKR balance transfer."""
    result = tx_service.execute_transaction(
        db,
        officer=officer,
        transaction_id=transaction_id,
    )
    # Persist both EXECUTED and terminal failure states (REJECTED/EXPIRED) with audit trail.
    db.commit()
    if not result.executed:
        response.status_code = status.HTTP_409_CONFLICT
    return ExecutionResponse(
        executed=result.executed,
        reason=result.reason,
        transaction=TransactionResponse.model_validate(result.transaction),
    )


@router.post("/{transaction_id}/reject", response_model=TransactionResponse)
def reject_transaction(
    transaction_id: str,
    body: RejectTransactionRequest,
    db: Annotated[Session, Depends(get_db)],
    tx_service: Annotated[TransactionService, Depends(get_transaction_service)],
    officer: Annotated[User, Depends(require_roles(UserRole.BANK_OFFICER))],
) -> TransactionResponse:
    """Manually reject a non-terminal DRAFT or APPROVED transaction."""
    tx = tx_service.reject_transaction(
        db,
        officer=officer,
        transaction_id=transaction_id,
        reason=body.reason,
    )
    db.commit()
    return TransactionResponse.model_validate(tx)

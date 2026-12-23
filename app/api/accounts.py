"""Simulated PKR bank account read endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_roles
from app.core.exceptions import AuthorizationError
from app.models.account import Account
from app.models.user import User, UserRole
from app.schemas.accounts import AccountResponse

router = APIRouter(prefix="/api/accounts", tags=["accounts"])


@router.get("", response_model=list[AccountResponse])
def list_accounts(
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.CUSTOMER, UserRole.BANK_OFFICER)),
    ],
) -> list[AccountResponse]:
    """List owned accounts (Customer) or all accounts (Bank Officer)."""
    stmt = select(Account).order_by(Account.id.asc())
    if current_user.role is UserRole.CUSTOMER:
        stmt = stmt.where(Account.owner_id == current_user.id)
    accounts = db.scalars(stmt).all()
    return [AccountResponse.model_validate(acct) for acct in accounts]


@router.get("/{account_id}", response_model=AccountResponse)
def get_account(
    account_id: int,
    db: Annotated[Session, Depends(get_db)],
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.CUSTOMER, UserRole.BANK_OFFICER)),
    ],
) -> AccountResponse:
    """Return one account if owned by the Customer or requested by a Bank Officer."""
    account = db.get(Account, account_id)
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    if current_user.role is UserRole.CUSTOMER and account.owner_id != current_user.id:
        raise AuthorizationError("Customer does not own this account.")
    return AccountResponse.model_validate(account)

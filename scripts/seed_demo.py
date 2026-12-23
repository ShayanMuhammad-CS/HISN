"""Idempotent classroom demo seed script for HISN.

Creates the five synthetic Pakistani demo users, three PKR customer accounts,
and the singleton ``audit_chain_head`` row (if missing). Never resets existing
passwords or account balances, and never stores plaintext passwords.

Usage (from repository root, with DATABASE_URL configured in .env or env):
    .\\.venv\\Scripts\\python.exe scripts\\seed_demo.py
"""

import sys
from dataclasses import dataclass, field
from decimal import Decimal

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import create_db_engine, create_session_factory, session_scope
from app.core.passwords import hash_password
from app.models import GENESIS_HASH, Account, AuditChainHead, User, UserRole


@dataclass(frozen=True, slots=True)
class DemoUserSpec:
    full_name: str
    username: str
    email: str
    role: UserRole
    demo_password: str


@dataclass(frozen=True, slots=True)
class DemoAccountSpec:
    owner_username: str
    account_number: str
    initial_balance: Decimal


# Clearly labelled DEMO-ONLY synthetic credentials (documented in DEMO.md).
DEMO_USERS: tuple[DemoUserSpec, ...] = (
    DemoUserSpec("Ahmed Khan", "ahmed", "ahmed@hisn.demo", UserRole.CUSTOMER, "HisnDemo@Ahmed2026!"),
    DemoUserSpec(
        "Ayesha Malik", "ayesha", "ayesha@hisn.demo", UserRole.CUSTOMER, "HisnDemo@Ayesha2026!"
    ),
    DemoUserSpec("Bilal Ahmed", "bilal", "bilal@hisn.demo", UserRole.CUSTOMER, "HisnDemo@Bilal2026!"),
    DemoUserSpec(
        "Usman Siddiqui",
        "usman",
        "usman@hisn.demo",
        UserRole.BANK_OFFICER,
        "HisnDemo@Usman2026!",
    ),
    DemoUserSpec(
        "Fatima Shah",
        "fatima",
        "fatima@hisn.demo",
        UserRole.SECURITY_ADMIN,
        "HisnDemo@Fatima2026!",
    ),
)

DEMO_ACCOUNTS: tuple[DemoAccountSpec, ...] = (
    DemoAccountSpec("ahmed", "PK00HISN00010001", Decimal("50000.00")),
    DemoAccountSpec("ayesha", "PK00HISN00010002", Decimal("25000.00")),
    DemoAccountSpec("bilal", "PK00HISN00010003", Decimal("10000.00")),
)


@dataclass(slots=True)
class SeedSummary:
    audit_head_created: bool = False
    users_created: list[str] = field(default_factory=list)
    users_existing: list[str] = field(default_factory=list)
    accounts_created: list[str] = field(default_factory=list)
    accounts_existing: list[str] = field(default_factory=list)


def seed_demo_data(session_factory: sessionmaker[Session]) -> SeedSummary:
    """Seed synthetic demo records idempotently without modifying existing data."""
    summary = SeedSummary()

    with session_scope(session_factory) as db:
        head = db.get(AuditChainHead, 1)
        if head is None:
            db.add(AuditChainHead(id=1, last_sequence_no=0, last_entry_hash=GENESIS_HASH))
            summary.audit_head_created = True

        users_by_username: dict[str, User] = {}
        for spec in DEMO_USERS:
            existing = db.execute(
                select(User).where(User.username == spec.username)
            ).scalar_one_or_none()
            if existing is not None:
                users_by_username[spec.username] = existing
                summary.users_existing.append(spec.username)
                continue

            user = User(
                username=spec.username,
                email=spec.email,
                password_hash=hash_password(spec.demo_password),
                role=spec.role,
                is_active=True,
            )
            db.add(user)
            db.flush()
            users_by_username[spec.username] = user
            summary.users_created.append(spec.username)

        for acct_spec in DEMO_ACCOUNTS:
            existing_acct = db.execute(
                select(Account).where(Account.account_number == acct_spec.account_number)
            ).scalar_one_or_none()
            if existing_acct is not None:
                summary.accounts_existing.append(acct_spec.account_number)
                continue

            owner = users_by_username[acct_spec.owner_username]
            db.add(
                Account(
                    account_number=acct_spec.account_number,
                    owner_id=owner.id,
                    currency="PKR",
                    balance=acct_spec.initial_balance,
                )
            )
            summary.accounts_created.append(acct_spec.account_number)

    return summary


def print_summary(summary: SeedSummary) -> None:
    print("HISN Demo Seed Summary")
    print("----------------------")
    print(f"audit_chain_head (id=1): {'created' if summary.audit_head_created else 'existing'}")
    print(f"Users created  ({len(summary.users_created)}): {', '.join(summary.users_created) or '-'}")
    print(f"Users existing ({len(summary.users_existing)}): {', '.join(summary.users_existing) or '-'}")
    print(
        f"Accounts created  ({len(summary.accounts_created)}): "
        f"{', '.join(summary.accounts_created) or '-'}"
    )
    print(
        f"Accounts existing ({len(summary.accounts_existing)}): "
        f"{', '.join(summary.accounts_existing) or '-'}"
    )


def main(database_url: SecretStr | str | None = None) -> int:
    try:
        engine = create_db_engine(database_url)
    except (TypeError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    try:
        factory = create_session_factory(engine)
        summary = seed_demo_data(factory)
        print_summary(summary)
    except SQLAlchemyError as exc:
        print(f"Database error while seeding demo data: {exc.__class__.__name__}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

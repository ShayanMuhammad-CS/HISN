"""Initial HISN 9-table schema and singleton audit_chain_head seed.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_GENESIS_HASH = "0" * 64
_BIGINT_PK = sa.BigInteger().with_variant(sa.Integer(), "sqlite")
_TINYINT_PK = sa.SmallInteger().with_variant(mysql.TINYINT(), "mysql")
_UTC_DATETIME = sa.DateTime(timezone=True).with_variant(mysql.DATETIME(fsp=6), "mysql")


def upgrade() -> None:
    """Create all 9 HISN tables, indexes, constraints, and audit_chain_head row."""
    dialect_name = op.get_context().dialect.name

    op.create_table(
        "users",
        sa.Column("id", _BIGINT_PK, autoincrement=True, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column(
            "role",
            sa.Enum(
                "CUSTOMER",
                "BANK_OFFICER",
                "SECURITY_ADMIN",
                name="user_role",
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("email", name="uq_users_email"),
        sa.UniqueConstraint("username", name="uq_users_username"),
    )

    op.create_table(
        "accounts",
        sa.Column("id", _BIGINT_PK, autoincrement=True, nullable=False),
        sa.Column("account_number", sa.String(length=32), nullable=False),
        sa.Column("owner_id", _BIGINT_PK, nullable=False),
        sa.Column("currency", sa.CHAR(length=3), server_default="PKR", nullable=False),
        sa.Column("balance", sa.Numeric(precision=18, scale=2), nullable=False),
        sa.Column(
            "status",
            sa.Enum("ACTIVE", "FROZEN", name="account_status", create_constraint=True),
            nullable=False,
        ),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.CheckConstraint("balance >= 0", name="balance_non_negative"),
        sa.CheckConstraint("currency = 'PKR'", name="currency_pkr"),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name="fk_accounts_owner_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_accounts"),
        sa.UniqueConstraint("account_number", name="uq_accounts_account_number"),
    )
    op.create_index("ix_accounts_owner_id_status", "accounts", ["owner_id", "status"])

    op.create_table(
        "public_keys",
        sa.Column("id", _BIGINT_PK, autoincrement=True, nullable=False),
        sa.Column("user_id", _BIGINT_PK, nullable=False),
        sa.Column("key_pem", sa.Text(), nullable=False),
        sa.Column("fingerprint_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column(
            "algorithm",
            sa.String(length=32),
            server_default="RSA-PSS-SHA256",
            nullable=False,
        ),
        sa.Column("modulus_bits", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "ACTIVE",
                "REPLACED",
                "REVOKED",
                name="public_key_status",
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("replaced_by_key_id", _BIGINT_PK, nullable=True),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.Column("revoked_at", _UTC_DATETIME, nullable=True),
        sa.Column("revocation_reason", sa.String(length=255), nullable=True),
        sa.CheckConstraint("modulus_bits >= 2048", name="modulus_bits_min_2048"),
        sa.ForeignKeyConstraint(
            ["replaced_by_key_id"],
            ["public_keys.id"],
            name="fk_public_keys_replaced_by_key_id_public_keys",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_public_keys_user_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_public_keys"),
        sa.UniqueConstraint("fingerprint_sha256", name="uq_public_keys_fingerprint_sha256"),
    )

    tx_constraints: list[sa.SchemaItem] = [
        sa.CheckConstraint("amount > 0", name="amount_positive"),
        sa.CheckConstraint("currency = 'PKR'", name="currency_pkr"),
        sa.CheckConstraint(
            "sender_account_id <> recipient_account_id",
            name="distinct_accounts",
        ),
        sa.ForeignKeyConstraint(
            ["customer_id"],
            ["users.id"],
            name="fk_transactions_customer_id_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["executed_by_id"],
            ["users.id"],
            name="fk_transactions_executed_by_id_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["recipient_account_id"],
            ["accounts.id"],
            name="fk_transactions_recipient_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["sender_account_id"],
            ["accounts.id"],
            name="fk_transactions_sender_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["signing_key_id"],
            ["public_keys.id"],
            name="fk_transactions_signing_key_id_public_keys",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_transactions"),
        sa.UniqueConstraint("challenge_id", name="uq_transactions_challenge_id"),
    ]
    if dialect_name == "sqlite":
        tx_constraints.append(
            sa.ForeignKeyConstraint(
                ["challenge_id"],
                ["approval_challenges.id"],
                name="fk_transactions_challenge_id_approval_challenges",
                ondelete="SET NULL",
            )
        )

    op.create_table(
        "transactions",
        sa.Column("id", sa.CHAR(length=36), nullable=False),
        sa.Column("customer_id", _BIGINT_PK, nullable=False),
        sa.Column("sender_account_id", _BIGINT_PK, nullable=False),
        sa.Column("recipient_account_id", _BIGINT_PK, nullable=False),
        sa.Column("amount", sa.Numeric(precision=18, scale=2), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), server_default="PKR", nullable=False),
        sa.Column(
            "state",
            sa.Enum(
                "DRAFT",
                "APPROVED",
                "EXECUTED",
                "REJECTED",
                "EXPIRED",
                name="transaction_state",
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("expires_at", _UTC_DATETIME, nullable=False),
        sa.Column("challenge_id", sa.CHAR(length=36), nullable=True),
        sa.Column("signing_key_id", _BIGINT_PK, nullable=True),
        sa.Column("canonical_payload", sa.Text(), nullable=True),
        sa.Column("payload_sha256", sa.CHAR(length=64), nullable=True),
        sa.Column("signature_b64", sa.Text(), nullable=True),
        sa.Column("approved_at", _UTC_DATETIME, nullable=True),
        sa.Column("executed_at", _UTC_DATETIME, nullable=True),
        sa.Column("executed_by_id", _BIGINT_PK, nullable=True),
        sa.Column("failure_reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.Column("updated_at", _UTC_DATETIME, nullable=False),
        *tx_constraints,
    )
    op.create_index("ix_transactions_state_expires_at", "transactions", ["state", "expires_at"])
    op.create_index(
        "ix_transactions_customer_id_created_at",
        "transactions",
        ["customer_id", "created_at"],
    )

    op.create_table(
        "approval_challenges",
        sa.Column("id", sa.CHAR(length=36), nullable=False),
        sa.Column("transaction_id", sa.CHAR(length=36), nullable=False),
        sa.Column("customer_id", _BIGINT_PK, nullable=False),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("expires_at", _UTC_DATETIME, nullable=False),
        sa.Column("consumed_at", _UTC_DATETIME, nullable=True),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.ForeignKeyConstraint(
            ["customer_id"],
            ["users.id"],
            name="fk_approval_challenges_customer_id_users",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["transaction_id"],
            ["transactions.id"],
            name="fk_approval_challenges_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_approval_challenges"),
        sa.UniqueConstraint("nonce_b64", name="uq_approval_challenges_nonce_b64"),
    )

    if dialect_name != "sqlite":
        op.create_foreign_key(
            "fk_transactions_challenge_id_approval_challenges",
            "transactions",
            "approval_challenges",
            ["challenge_id"],
            ["id"],
            ondelete="SET NULL",
        )

    op.create_table(
        "auth_tickets",
        sa.Column("jti", sa.CHAR(length=36), nullable=False),
        sa.Column("user_id", _BIGINT_PK, nullable=False),
        sa.Column(
            "ticket_type",
            sa.Enum("TGT", "SERVICE", name="ticket_type", create_constraint=True),
            nullable=False,
        ),
        sa.Column("service_name", sa.String(length=64), nullable=True),
        sa.Column("parent_tgt_jti", sa.CHAR(length=36), nullable=True),
        sa.Column("session_key_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("issued_at", _UTC_DATETIME, nullable=False),
        sa.Column("expires_at", _UTC_DATETIME, nullable=False),
        sa.Column("revoked_at", _UTC_DATETIME, nullable=True),
        sa.ForeignKeyConstraint(
            ["parent_tgt_jti"],
            ["auth_tickets.jti"],
            name="fk_auth_tickets_parent_tgt_jti_auth_tickets",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_auth_tickets_user_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("jti", name="pk_auth_tickets"),
    )

    op.create_table(
        "ticket_authenticator_nonces",
        sa.Column("id", _BIGINT_PK, autoincrement=True, nullable=False),
        sa.Column("ticket_jti", sa.CHAR(length=36), nullable=False),
        sa.Column("nonce_b64", sa.String(length=64), nullable=False),
        sa.Column("expires_at", _UTC_DATETIME, nullable=False),
        sa.Column("created_at", _UTC_DATETIME, nullable=False),
        sa.ForeignKeyConstraint(
            ["ticket_jti"],
            ["auth_tickets.jti"],
            name="fk_ticket_authenticator_nonces_ticket_jti_auth_tickets",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ticket_authenticator_nonces"),
        sa.UniqueConstraint(
            "ticket_jti",
            "nonce_b64",
            name="uq_ticket_authenticator_nonces_ticket_jti_nonce_b64",
        ),
    )

    op.create_table(
        "audit_chain_head",
        sa.Column("id", _TINYINT_PK, autoincrement=False, nullable=False),
        sa.Column("last_sequence_no", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column(
            "last_entry_hash",
            sa.CHAR(length=64),
            server_default=_GENESIS_HASH,
            nullable=False,
        ),
        sa.Column("updated_at", _UTC_DATETIME, nullable=False),
        sa.CheckConstraint("id = 1", name="singleton_id"),
        sa.PrimaryKeyConstraint("id", name="pk_audit_chain_head"),
    )

    op.execute(
        sa.text(
            "INSERT INTO audit_chain_head (id, last_sequence_no, last_entry_hash, updated_at) "
            "VALUES (1, 0, :genesis_hash, '2026-01-01 00:00:00')"
        ).bindparams(genesis_hash=_GENESIS_HASH)
    )

    op.create_table(
        "audit_logs",
        sa.Column("sequence_no", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("event_id", sa.CHAR(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor_id", _BIGINT_PK, nullable=True),
        sa.Column("actor_role", sa.String(length=32), nullable=True),
        sa.Column("target_type", sa.String(length=32), nullable=True),
        sa.Column("target_id", sa.String(length=64), nullable=True),
        sa.Column(
            "outcome",
            sa.Enum("SUCCESS", "DENIED", "FAILED", name="audit_outcome", create_constraint=True),
            nullable=False,
        ),
        sa.Column("event_data_json", sa.Text(), nullable=False),
        sa.Column("occurred_at", _UTC_DATETIME, nullable=False),
        sa.Column("prev_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("entry_hash", sa.CHAR(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_id"], ["users.id"], name="fk_audit_logs_actor_id_users", ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("sequence_no", name="pk_audit_logs"),
        sa.UniqueConstraint("entry_hash", name="uq_audit_logs_entry_hash"),
        sa.UniqueConstraint("event_id", name="uq_audit_logs_event_id"),
    )


def downgrade() -> None:
    """Drop all 9 HISN tables in reverse dependency order."""
    dialect_name = op.get_context().dialect.name

    op.drop_table("audit_logs")
    op.drop_table("audit_chain_head")
    op.drop_table("ticket_authenticator_nonces")
    op.drop_table("auth_tickets")

    if dialect_name != "sqlite":
        op.drop_constraint(
            "fk_transactions_challenge_id_approval_challenges",
            "transactions",
            type_="foreignkey",
        )

    op.drop_table("approval_challenges")
    op.drop_index("ix_transactions_customer_id_created_at", table_name="transactions")
    op.drop_index("ix_transactions_state_expires_at", table_name="transactions")
    op.drop_table("transactions")
    op.drop_table("public_keys")
    op.drop_index("ix_accounts_owner_id_status", table_name="accounts")
    op.drop_table("accounts")
    op.drop_table("users")

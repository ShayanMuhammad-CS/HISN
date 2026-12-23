from decimal import Decimal
from pathlib import Path

from sqlalchemy import select

from app.core.database import Base, create_db_engine, create_session_factory, session_scope
from app.core.passwords import verify_password
from app.models import GENESIS_HASH, Account, AuditChainHead, User, UserRole
from scripts.seed_demo import DEMO_USERS, seed_demo_data

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sqlite_factory(tmp_path: Path):
    db_file = tmp_path / "seed_test.sqlite"
    engine = create_db_engine(f"sqlite+pysqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(engine)
    return engine, create_session_factory(engine)


def test_seed_creates_five_users_three_accounts_and_chain_head(tmp_path: Path) -> None:
    engine, factory = _sqlite_factory(tmp_path)
    try:
        summary = seed_demo_data(factory)
        assert summary.audit_head_created is True
        assert set(summary.users_created) == {"ahmed", "ayesha", "bilal", "usman", "fatima"}
        assert len(summary.accounts_created) == 3

        with session_scope(factory) as db:
            users = {u.username: u for u in db.scalars(select(User)).all()}
            assert len(users) == 5
            assert users["ahmed"].role is UserRole.CUSTOMER
            assert users["ayesha"].role is UserRole.CUSTOMER
            assert users["bilal"].role is UserRole.CUSTOMER
            assert users["usman"].role is UserRole.BANK_OFFICER
            assert users["fatima"].role is UserRole.SECURITY_ADMIN

            # Passwords are Argon2id hashed, never stored in plaintext.
            for spec in DEMO_USERS:
                u = users[spec.username]
                assert u.password_hash.startswith("$argon2id$")
                assert u.password_hash != spec.demo_password
                assert verify_password(spec.demo_password, u.password_hash) is True

            accounts = {a.account_number: a for a in db.scalars(select(Account)).all()}
            assert len(accounts) == 3
            assert accounts["PK00HISN00010001"].owner_id == users["ahmed"].id
            assert accounts["PK00HISN00010002"].owner_id == users["ayesha"].id
            assert accounts["PK00HISN00010003"].owner_id == users["bilal"].id
            assert all(a.currency == "PKR" and a.balance > Decimal("0.00") for a in accounts.values())

            head = db.get(AuditChainHead, 1)
            assert head is not None
            assert head.last_sequence_no == 0
            assert head.last_entry_hash == GENESIS_HASH
    finally:
        engine.dispose()


def test_seed_is_idempotent_and_preserves_existing_passwords_and_balances(tmp_path: Path) -> None:
    engine, factory = _sqlite_factory(tmp_path)
    try:
        seed_demo_data(factory)

        # Simulate user password change and transfer balance update.
        with session_scope(factory) as db:
            ahmed = db.execute(select(User).where(User.username == "ahmed")).scalar_one()
            ahmed.password_hash = "$argon2id$custom-preserved-hash"
            acct = db.execute(
                select(Account).where(Account.account_number == "PK00HISN00010001")
            ).scalar_one()
            acct.balance = Decimal("12345.67")

        # Re-run seeding.
        summary2 = seed_demo_data(factory)
        assert summary2.audit_head_created is False
        assert summary2.users_created == []
        assert len(summary2.users_existing) == 5
        assert summary2.accounts_created == []
        assert len(summary2.accounts_existing) == 3

        with session_scope(factory) as db:
            ahmed = db.execute(select(User).where(User.username == "ahmed")).scalar_one()
            acct = db.execute(
                select(Account).where(Account.account_number == "PK00HISN00010001")
            ).scalar_one()
            assert ahmed.password_hash == "$argon2id$custom-preserved-hash"
            assert acct.balance == Decimal("12345.67")
            assert len(db.scalars(select(User)).all()) == 5
            assert len(db.scalars(select(Account)).all()) == 3
    finally:
        engine.dispose()


def test_bootstrap_css_is_bundled_locally_and_referenced_by_base_template() -> None:
    css_file = REPO_ROOT / "app" / "static" / "css" / "bootstrap.min.css"
    base_html = (REPO_ROOT / "app" / "templates" / "base.html").read_text(encoding="utf-8")

    assert css_file.is_file()
    assert css_file.stat().st_size > 100_000
    assert '/static/css/bootstrap.min.css' in base_html
    assert 'cdn.jsdelivr.net' not in base_html

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from app.models import GENESIS_HASH

REPO_ROOT = Path(__file__).resolve().parent.parent


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_offline_mysql_sql_generation_contains_all_tables_and_seed(capsys) -> None:
    cfg = _alembic_config("mysql+pymysql://placeholder:placeholder@localhost:3306/hisn")

    command.upgrade(cfg, "head", sql=True)
    sql = capsys.readouterr().out

    for table_name in (
        "users",
        "accounts",
        "public_keys",
        "transactions",
        "approval_challenges",
        "auth_tickets",
        "ticket_authenticator_nonces",
        "audit_chain_head",
        "audit_logs",
    ):
        assert f"CREATE TABLE {table_name}" in sql

    assert "ck_accounts_balance_non_negative" in sql
    assert "ck_accounts_ck_" not in sql
    assert "ck_audit_chain_head_singleton_id" in sql
    assert "ck_audit_chain_head_ck_" not in sql
    assert (
        "ALTER TABLE transactions ADD CONSTRAINT "
        "fk_transactions_challenge_id_approval_challenges"
    ) in sql
    assert "INSERT INTO audit_chain_head" in sql
    assert GENESIS_HASH in sql
    assert "sequence_no BIGINT NOT NULL AUTO_INCREMENT" not in sql


def test_sqlite_upgrade_downgrade_roundtrip_and_audit_head_seed(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_test.sqlite"
    db_url = f"sqlite+pysqlite:///{db_path.as_posix()}"
    cfg = _alembic_config(db_url)

    command.upgrade(cfg, "head")

    engine = create_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
        expected = {
            "users",
            "accounts",
            "public_keys",
            "transactions",
            "approval_challenges",
            "auth_tickets",
            "ticket_authenticator_nonces",
            "audit_chain_head",
            "audit_logs",
            "alembic_version",
        }
        assert expected == tables

        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT id, last_sequence_no, last_entry_hash FROM audit_chain_head")
            ).one()
        assert row == (1, 0, GENESIS_HASH)
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")

    engine = create_engine(db_url)
    try:
        remaining = set(inspect(engine).get_table_names())
        assert remaining == {"alembic_version"}
    finally:
        engine.dispose()

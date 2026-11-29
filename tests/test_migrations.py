import sqlite3

import pytest

from app.db import DatabaseConnection
from app.migrations.runner import apply_migrations


@pytest.fixture
def db():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")

    database = DatabaseConnection(connection)

    yield database

    database.close()


def test_migration_runs_and_is_recorded(db):
    def upgrade(database):
        database.execute(
            "CREATE TABLE migration_example (id INTEGER PRIMARY KEY)"
        )

    apply_migrations(
        db,
        [("001", "Create example table", upgrade)],
    )

    record = db.execute(
        "SELECT * FROM schema_migrations WHERE version=?",
        ("001",),
    ).fetchone()

    table = db.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type='table' AND name='migration_example'
        """
    ).fetchone()

    assert record is not None
    assert record["description"] == "Create example table"
    assert table is not None


def test_completed_migration_is_not_repeated(db):
    executions = []

    def upgrade(database):
        executions.append("executed")
        database.execute(
            "CREATE TABLE migration_once (id INTEGER PRIMARY KEY)"
        )

    migrations = [("001", "Run once", upgrade)]

    apply_migrations(db, migrations)
    apply_migrations(db, migrations)

    assert executions == ["executed"]


def test_failed_migration_is_rolled_back_and_not_recorded(db):
    def upgrade(database):
        database.execute(
            "CREATE TABLE migration_failure (id INTEGER PRIMARY KEY)"
        )
        raise RuntimeError("Simulated migration failure")

    with pytest.raises(RuntimeError, match="Simulated migration failure"):
        apply_migrations(
            db,
            [("001", "Fail deliberately", upgrade)],
        )

    table = db.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type='table' AND name='migration_failure'
        """
    ).fetchone()

    record = db.execute(
        "SELECT * FROM schema_migrations WHERE version=?",
        ("001",),
    ).fetchone()

    assert table is None
    assert record is None


def test_duplicate_migration_versions_are_rejected(db):
    def upgrade(database):
        pass

    migrations = [
        ("001", "First", upgrade),
        ("001", "Duplicate", upgrade),
    ]

    with pytest.raises(ValueError, match="Duplicate migration version"):
        apply_migrations(db, migrations)


def test_platform_foundation_creates_all_platform_tables(db):
    from app.migrations.versions.v0004_platform_foundation import upgrade

    upgrade(db)

    expected_tables = {
        "platform_admins",
        "organisations",
        "platform_sessions",
        "subscription_plans",
        "subscriptions",
        "subscription_payments",
        "platform_audit_logs",
        "platform_messages",
    }

    actual_tables = {
        record["name"]
        for record in db.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type='table'
            """
        ).fetchall()
    }

    assert expected_tables.issubset(actual_tables)

    payment_columns = {
        column["name"]: column
        for column in db.execute(
            "PRAGMA table_info(subscription_payments)"
        ).fetchall()
    }

    assert "organisation_id" in payment_columns
    assert "subscription_id" in payment_columns
    assert "amount" in payment_columns
    assert "NUMERIC(14,2)" in payment_columns["amount"]["type"].upper()


def test_subscription_payment_reference_is_globally_unique(db):
    from app.migrations.versions.v0004_platform_foundation import upgrade

    upgrade(db)

    for code in ("ORGONE", "ORGTWO"):
        db.execute(
            """
            INSERT INTO organisations
            (name, code, contact_name, contact_email, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (code, code, "Contact", f"{code.lower()}@example.com", "2026-11-29"),
        )

    db.execute(
        """
        INSERT INTO subscription_payments
        (organisation_id, amount, provider, reference, submitted_at)
        VALUES (1, 50000, 'MTN', 'PAY-REF-001', '2026-11-29')
        """
    )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO subscription_payments
            (organisation_id, amount, provider, reference, submitted_at)
            VALUES (2, 50000, 'AIRTEL', 'PAY-REF-001', '2026-11-29')
            """
        )


def test_subscription_payment_cannot_reference_another_organisation(db):
    from app.migrations.versions.v0004_platform_foundation import upgrade

    upgrade(db)

    for code in ("ORGONE", "ORGTWO"):
        db.execute(
            """
            INSERT INTO organisations
            (name, code, contact_name, contact_email, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (code, code, "Contact", f"{code.lower()}@example.com", "2026-11-29"),
        )

    db.execute(
        """
        INSERT INTO subscription_plans
        (name, amount, billing_interval, created_at)
        VALUES ('Starter', 50000, 'monthly', '2026-11-29')
        """
    )

    for organisation_id in (1, 2):
        db.execute(
            """
            INSERT INTO subscriptions
            (organisation_id, plan_id, created_at, updated_at)
            VALUES (?, 1, '2026-11-29', '2026-11-29')
            """,
            (organisation_id,),
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO subscription_payments
            (organisation_id, subscription_id, amount, submitted_at)
            VALUES (1, 2, 50000, '2026-11-29')
            """
        )

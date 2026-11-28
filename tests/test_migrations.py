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

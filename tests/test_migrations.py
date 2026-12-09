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


def test_organisation_ownership_preserves_existing_records(db):
    from app.migrations.versions.v0004_platform_foundation import (
        upgrade as create_platform_foundation,
    )
    from app.migrations.versions.v0005_organisation_ownership import (
        upgrade as add_organisation_ownership,
    )

    # Minimal representation of the existing educational tables.
    db.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE classes (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        )
    """)
    db.execute("""
        CREATE TABLE subjects (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        )
    """)

    create_platform_foundation(db)

    db.execute(
        """
        INSERT INTO users (id, full_name, email, role)
        VALUES (1, 'Existing Administrator', 'existing@example.com', 'admin')
        """
    )
    db.execute(
        "INSERT INTO classes (id, name) VALUES (1, 'S1')"
    )
    db.execute(
        "INSERT INTO subjects (id, name) VALUES (1, 'Biology')"
    )

    add_organisation_ownership(db)

    first_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    organisation = db.execute(
        """
        SELECT contact_name, contact_email
        FROM organisations
        WHERE id=?
        """,
        (first_org,),
    ).fetchone()

    assert organisation["contact_name"] == "Unassigned"
    assert organisation["contact_email"] == "unassigned@holidayhub.local"

    existing_admin = db.execute(
        "SELECT email, role FROM users WHERE id=1"
    ).fetchone()
    assert existing_admin["email"] == "existing@example.com"
    assert existing_admin["role"] == "admin"

    # All existing records should be retained and assigned.
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM classes").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM subjects").fetchone()[0] == 1

    for table in ("users", "classes", "subjects"):
        record = db.execute(
            f"SELECT organisation_id FROM {table} WHERE id=1"
        ).fetchone()
        assert record["organisation_id"] == first_org

    # An existing assignment to another organisation must not be overwritten.
    db.execute(
        """
        INSERT INTO organisations
            (name, code, status, contact_name, contact_email, created_at)
        VALUES (
            'Second Hub', 'SECONDHUB', 'active',
            'Second Admin', 'second@example.com', CURRENT_TIMESTAMP
        )
        """
    )
    second_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("SECONDHUB",),
    ).fetchone()["id"]

    db.execute(
        "UPDATE users SET organisation_id=? WHERE id=1",
        (second_org,),
    )

    # Re-running the migration must be safe and must not duplicate the first org.
    add_organisation_ownership(db)

    assert db.execute(
        "SELECT COUNT(*) FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()[0] == 1

    assert db.execute(
        "SELECT organisation_id FROM users WHERE id=1"
    ).fetchone()["organisation_id"] == second_org

    assert db.execute(
        "SELECT COUNT(*) FROM classes"
    ).fetchone()[0] == 1

    assert db.execute(
        "SELECT COUNT(*) FROM subjects"
    ).fetchone()[0] == 1


def test_all_migrations_add_ownership_to_full_application_schema(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS
    from app.migrations.versions.v0006_remaining_organisation_ownership import (
        TENANT_TABLES,
        upgrade as add_remaining_ownership,
    )

    # Build the actual application schema in isolated in-memory SQLite.
    db.connection.executescript(SCHEMA)
    db.commit()

    # Apply all registered migrations in order.
    apply_migrations(db, MIGRATIONS)

    organisation = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()

    assert organisation is not None

    organisation_id = organisation["id"]

    # Every remaining educational table must have the ownership column.
    for table in TENANT_TABLES:
        columns = db.execute(
            f"PRAGMA table_info({table})"
        ).fetchall()

        assert any(
            column["name"] == "organisation_id"
            for column in columns
        ), f"{table} is missing organisation_id"

        index = db.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type='index' AND name=?
            """,
            (f"idx_{table}_organisation_id",),
        ).fetchone()

        assert index is not None, f"{table} is missing its organisation index"

    # Re-running migration 0006 must remain safe.
    add_remaining_ownership(db)

    assert db.execute(
        "SELECT COUNT(*) FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()[0] == 1

    assert organisation_id > 0


def test_tenant_scoped_uniqueness_allows_same_values_across_organisations(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, MIGRATIONS)

    first_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    db.execute(
        """
        INSERT INTO organisations
            (name, code, status, contact_name, contact_email, created_at)
        VALUES
            ('Second Hub', 'SECONDHUB', 'active',
             'Second Admin', 'second@example.com', '2026-12-01')
        """
    )
    second_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("SECONDHUB",),
    ).fetchone()["id"]

    for organisation_id in (first_org, second_org):
        db.execute(
            """
            INSERT INTO users
                (full_name, email, password_hash, role, created_at,
                 organisation_id)
            VALUES
                ('Hub Admin', 'admin@example.com', 'hash', 'admin',
                 '2026-12-01', ?)
            """,
            (organisation_id,),
        )
        db.execute(
            """
            INSERT INTO classes (id, level, name, organisation_id)
            VALUES (?, 'O-Level', 'S1', ?)
            """,
            (organisation_id, organisation_id),
        )
        db.execute(
            """
            INSERT INTO subjects (name, organisation_id)
            VALUES ('Biology', ?)
            """,
            (organisation_id,),
        )

    assert db.execute(
        "SELECT COUNT(*) FROM users WHERE email=?",
        ("admin@example.com",),
    ).fetchone()[0] == 2

    assert db.execute(
        "SELECT COUNT(*) FROM classes WHERE name=?",
        ("S1",),
    ).fetchone()[0] == 2

    assert db.execute(
        "SELECT COUNT(*) FROM subjects WHERE name=?",
        ("Biology",),
    ).fetchone()[0] == 2

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO users
                (full_name, email, password_hash, role, created_at,
                 organisation_id)
            VALUES ('Duplicate', 'admin@example.com', 'hash', 'admin',
                    '2026-12-01', ?)
            """,
            (first_org,),
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO classes (id, level, name, organisation_id)
            VALUES (999, 'O-Level', 'S1', ?)
            """,
            (first_org,),
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO subjects (name, organisation_id)
            VALUES ('Biology', ?)
            """,
            (first_org,),
        )


def test_tenant_uniqueness_preserves_existing_records_and_foreign_keys(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, MIGRATIONS[:-2])

    org_id = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    db.execute("""
        INSERT INTO users (
            id, full_name, email, phone, password_hash, role,
            created_at, is_hidden, organisation_id
        )
        VALUES (41, 'Preserved Student', 'preserved@example.com',
                '0701234567', 'hash', 'student', '2026-12-01', 1, ?)
    """, (org_id,))

    db.execute("""
        INSERT INTO classes (id, level, name, organisation_id)
        VALUES (42, 'O-Level', 'Preserved S1', ?)
    """, (org_id,))

    db.execute("""
        INSERT INTO subjects (id, name, organisation_id)
        VALUES (43, 'Preserved Biology', ?)
    """, (org_id,))

    db.execute("""
        INSERT INTO student_profiles
            (user_id, class_id, admission_no, guardian_contact)
        VALUES (41, 42, 'ADM-041', '0711111111')
    """)
    db.commit()

    ownership_migration = [m for m in MIGRATIONS if m[0] == '0011']
    apply_migrations(db, ownership_migration)

    user = db.execute(
        "SELECT * FROM users WHERE id=41"
    ).fetchone()
    assert user["email"] == "preserved@example.com"
    assert user["phone"] == "0701234567"
    assert user["is_hidden"] == 1
    assert user["organisation_id"] == org_id

    class_row = db.execute(
        "SELECT * FROM classes WHERE id=42"
    ).fetchone()
    assert class_row["name"] == "Preserved S1"

    subject = db.execute(
        "SELECT * FROM subjects WHERE id=43"
    ).fetchone()
    assert subject["name"] == "Preserved Biology"

    profile = db.execute(
        "SELECT * FROM student_profiles WHERE user_id=41"
    ).fetchone()
    assert profile["class_id"] == 42
    assert profile["admission_no"] == "ADM-041"
    assert profile["guardian_contact"] == "0711111111"

    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1

    # Required ownership must reject NULL organisation IDs.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO users (
                full_name, email, password_hash, role, created_at,
                organisation_id
            )
            VALUES ('Unowned User', 'unowned@example.com', 'hash',
                    'student', '2026-12-05', NULL)
        """)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO classes (id, level, name, organisation_id)
            VALUES (900, 'O-Level', 'Unowned Class', NULL)
        """)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO subjects (name, organisation_id)
            VALUES ('Unowned Subject', NULL)
        """)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO student_profiles
                (user_id, class_id, admission_no, guardian_contact)
            VALUES (999, 42, 'INVALID-USER', '0700000000')
        """)

    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_sqlite_foreign_keys_are_restored_after_failed_rebuild(db):
    def failing_upgrade(database):
        database.execute("""
            CREATE TABLE temporary_migration_table (
                id INTEGER PRIMARY KEY
            )
        """)
        raise RuntimeError("Intentional migration failure")

    failing_upgrade.requires_sqlite_foreign_keys_off = True

    with pytest.raises(
        RuntimeError,
        match="Intentional migration failure",
    ):
        apply_migrations(
            db,
            [("9999", "Intentional failure test", failing_upgrade)],
        )

    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1

    temporary_table = db.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type='table' AND name='temporary_migration_table'
        """
    ).fetchone()
    assert temporary_table is None

    applied = db.execute(
        "SELECT version FROM schema_migrations WHERE version=?",
        ("9999",),
    ).fetchone()
    assert applied is None



def test_question_drawings_migration_preserves_existing_answers(db):
    from app.migrations.versions.v0008_question_drawings import upgrade

    db.execute("""
        CREATE TABLE answers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id INTEGER,
            question_id INTEGER,
            answer_text TEXT,
            uploaded_file TEXT,
            UNIQUE(submission_id, question_id)
        )
    """)

    db.execute(
        """
        INSERT INTO answers
        (id, submission_id, question_id, answer_text, uploaded_file)
        VALUES (1, 10, 20, 'My written answer', 'scripts/student-script.pdf')
        """
    )

    upgrade(db)
    upgrade(db)

    columns = {
        row["name"]
        for row in db.execute("PRAGMA table_info(answers)").fetchall()
    }

    answer = db.execute(
        "SELECT * FROM answers WHERE id=?",
        (1,),
    ).fetchone()

    assert "drawing_file" in columns
    assert answer["answer_text"] == "My written answer"
    assert answer["uploaded_file"] == "scripts/student-script.pdf"
    assert answer["drawing_file"] is None


def test_scheduled_release_migration_enforces_tenant_and_pending_rules(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS
    from app.migrations.versions.v0010_scheduled_result_releases import upgrade

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, MIGRATIONS)

    first_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    db.execute("""
        INSERT INTO organisations (
            name, code, status, contact_name, contact_email, created_at
        )
        VALUES (
            'Second Hub', 'SECONDHUB', 'active',
            'Second Admin', 'second@example.com', '2026-12-04T10:00:00Z'
        )
    """)
    second_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("SECONDHUB",),
    ).fetchone()["id"]

    db.execute("""
        INSERT INTO submissions (
            id, test_id, student_id, status, submitted_at,
            updated_at, organisation_id
        )
        VALUES (101, 1, 11, 'Submitted', '2026-12-04T10:00:00Z',
                '2026-12-04T10:00:00Z', ?)
    """, (first_org,))

    # Re-running the migration must be safe.
    upgrade(db)

    db.execute("""
        INSERT INTO submission_release_schedules (
            submission_id, organisation_id, scheduled_at,
            created_by, created_at, updated_at
        )
        VALUES (101, ?, '2026-12-05T07:00:00Z',
                1, '2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z')
    """, (first_org,))

    # A schedule cannot claim a submission owned by another organisation.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO submission_release_schedules (
                submission_id, organisation_id, scheduled_at,
                created_by, created_at, updated_at
            )
            VALUES (101, ?, '2026-12-05T08:00:00Z',
                    1, '2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z')
        """, (second_org,))

    # Only one pending schedule is allowed for the same submission.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO submission_release_schedules (
                submission_id, organisation_id, scheduled_at,
                created_by, created_at, updated_at
            )
            VALUES (101, ?, '2026-12-06T07:00:00Z',
                    1, '2026-12-04T10:00:00Z', '2026-12-04T10:00:00Z')
        """, (first_org,))

    # A cancelled schedule remains in history but permits a replacement.
    db.execute("""
        UPDATE submission_release_schedules
        SET status='cancelled', cancelled_at='2026-12-04T11:00:00Z'
        WHERE submission_id=101 AND organisation_id=?
    """, (first_org,))

    db.execute("""
        INSERT INTO submission_release_schedules (
            submission_id, organisation_id, scheduled_at,
            created_by, created_at, updated_at
        )
        VALUES (101, ?, '2026-12-07T07:00:00Z',
                1, '2026-12-04T11:00:00Z', '2026-12-04T11:00:00Z')
    """, (first_org,))

    schedules = db.execute("""
        SELECT status FROM submission_release_schedules
        WHERE submission_id=101 AND organisation_id=?
        ORDER BY id
    """, (first_org,)).fetchall()

    assert [row["status"] for row in schedules] == ["cancelled", "pending"]


def test_required_audit_ownership_preserves_history_and_enforces_constraints(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, [m for m in MIGRATIONS if m[0] <= "0011"])

    organisation_id = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    db.execute("""
        INSERT INTO audit_logs (
            id, actor_id, action, target_type, target_id,
            details, created_at, organisation_id
        )
        VALUES (
            7001, 17, 'student_updated', 'user', '17',
            'Preserve this audit history',
            '2026-12-05T10:00:00Z', ?
        )
    """, (organisation_id,))
    db.commit()

    audit_migration = [m for m in MIGRATIONS if m[0] == "0012"]
    apply_migrations(db, audit_migration)

    record = db.execute(
        "SELECT * FROM audit_logs WHERE id=7001"
    ).fetchone()

    assert record["actor_id"] == 17
    assert record["action"] == "student_updated"
    assert record["target_type"] == "user"
    assert record["target_id"] == "17"
    assert record["details"] == "Preserve this audit history"
    assert record["created_at"] == "2026-12-05T10:00:00Z"
    assert record["organisation_id"] == organisation_id

    columns = {
        column["name"]: column
        for column in db.execute("PRAGMA table_info(audit_logs)").fetchall()
    }
    assert columns["organisation_id"]["notnull"] == 1

    foreign_keys = db.execute(
        "PRAGMA foreign_key_list(audit_logs)"
    ).fetchall()
    assert any(
        fk["table"] == "organisations"
        and fk["from"] == "organisation_id"
        and fk["to"] == "id"
        for fk in foreign_keys
    )

    index = db.execute(
        """
        SELECT name FROM sqlite_master
        WHERE type='index' AND name='idx_audit_logs_organisation_id'
        """
    ).fetchone()
    assert index is not None

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO audit_logs (
                action, target_type, target_id, details, created_at
            )
            VALUES (
                'invalid', 'user', '1', 'Missing organisation',
                '2026-12-05T11:00:00Z'
            )
        """)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO audit_logs (
                action, target_type, target_id, details,
                created_at, organisation_id
            )
            VALUES (
                'invalid', 'user', '1', 'Unknown organisation',
                '2026-12-05T11:00:00Z', 999999
            )
        """)

    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_required_audit_ownership_rejects_unowned_history_without_recording(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, [m for m in MIGRATIONS if m[0] <= "0011"])

    db.execute("""
        INSERT INTO audit_logs (
            action, target_type, target_id, details,
            created_at, organisation_id
        )
        VALUES (
            'legacy_unowned', 'user', '5', 'Must not be discarded',
            '2026-12-05T12:00:00Z', NULL
        )
    """)
    db.commit()

    audit_migration = [m for m in MIGRATIONS if m[0] == "0012"]

    with pytest.raises(RuntimeError, match="audit_logs contains 1 records"):
        apply_migrations(db, audit_migration)

    assert db.execute(
        "SELECT COUNT(*) FROM audit_logs WHERE action='legacy_unowned'"
    ).fetchone()[0] == 1

    assert db.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE version='0012'"
    ).fetchone()[0] == 0

    assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_platform_audit_indexes_are_created_idempotently_and_preserve_history(db):
    from app.migrations.versions.v0004_platform_foundation import (
        upgrade as create_platform_foundation,
    )
    from app.migrations.versions.v0013_platform_audit_indexes import (
        upgrade as add_platform_audit_indexes,
    )

    create_platform_foundation(db)

    db.execute(
        """
        INSERT INTO platform_admins
        (full_name, email, password_hash, created_at)
        VALUES ('Platform Admin', 'platform@example.com', 'test-hash', '2026-12-05')
        """
    )

    db.execute(
        """
        INSERT INTO platform_audit_logs
        (actor_admin_id, action, target_type, target_id, details, created_at)
        VALUES (1, 'organisation_approved', 'organisation', '7',
                'Approval history', '2026-12-05')
        """
    )

    add_platform_audit_indexes(db)
    add_platform_audit_indexes(db)

    indexes = {
        record["name"]
        for record in db.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }

    assert "idx_platform_audit_logs_actor" in indexes
    assert "idx_platform_audit_logs_created_at" in indexes

    actor_columns = [
        record["name"]
        for record in db.execute(
            "PRAGMA index_info(idx_platform_audit_logs_actor)"
        ).fetchall()
    ]
    date_columns = [
        record["name"]
        for record in db.execute(
            "PRAGMA index_info(idx_platform_audit_logs_created_at)"
        ).fetchall()
    ]

    assert actor_columns == ["actor_admin_id"]
    assert date_columns == ["created_at"]

    db.execute("DELETE FROM platform_admins WHERE id = 1")

    history = db.execute(
        "SELECT * FROM platform_audit_logs WHERE id = 1"
    ).fetchone()

    assert history is not None
    assert history["actor_admin_id"] is None
    assert history["action"] == "organisation_approved"
    assert history["details"] == "Approval history"

def test_platform_mfa_migration_is_idempotent_and_preserves_existing_data(db):
    from app.migrations.versions.v0004_platform_foundation import upgrade as create_platform_foundation
    from app.migrations.versions.v0014_platform_mfa import upgrade as add_platform_mfa

    create_platform_foundation(db)
    db.execute("INSERT INTO platform_admins (full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?)", ("Platform Admin", "mfa@example.com", "test-hash", "2026-12-06"))
    db.execute("INSERT INTO platform_sessions (admin_id, session_token_hash, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)", (1, "existing-session-hash", "2026-12-06", "2026-12-07", "2026-12-06"))

    add_platform_mfa(db)
    add_platform_mfa(db)

    admin_columns = {record["name"] for record in db.execute("PRAGMA table_info(platform_admins)").fetchall()}
    session_columns = {record["name"] for record in db.execute("PRAGMA table_info(platform_sessions)").fetchall()}

    assert {"mfa_enabled", "mfa_secret_encrypted", "mfa_pending_secret_encrypted", "mfa_verified_at", "mfa_last_used_step"}.issubset(admin_columns)
    assert "mfa_verified_at" in session_columns

    admin = db.execute("SELECT * FROM platform_admins WHERE id=1").fetchone()
    session = db.execute("SELECT * FROM platform_sessions WHERE id=1").fetchone()
    assert admin["email"] == "mfa@example.com"
    assert admin["mfa_enabled"] == 0
    assert admin["mfa_secret_encrypted"] is None
    assert session["session_token_hash"] == "existing-session-hash"
    assert session["mfa_verified_at"] is None

    db.execute("INSERT INTO platform_mfa_recovery_codes (admin_id, code_hash, created_at) VALUES (?, ?, ?)", (1, "hashed-recovery-code", "2026-12-06"))
    recovery = db.execute("SELECT * FROM platform_mfa_recovery_codes WHERE admin_id=1").fetchone()
    assert recovery is not None
    assert recovery["code_hash"] == "hashed-recovery-code"

    indexes = {record["name"] for record in db.execute("SELECT name FROM sqlite_master WHERE type=\x27index\x27").fetchall()}
    assert "idx_platform_mfa_recovery_admin" in indexes
    assert "idx_platform_sessions_mfa" in indexes


def test_organisation_owners_enforce_tenant_relationships(db):
    from app.db import SCHEMA
    from app.migrations.versions import MIGRATIONS
    from app.migrations.versions.v0015_organisation_owners import upgrade

    db.connection.executescript(SCHEMA)
    db.commit()
    apply_migrations(db, MIGRATIONS)

    first_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()["id"]

    db.execute("""
        INSERT INTO organisations
            (name, code, status, contact_name, contact_email, created_at)
        VALUES
            ('Second Hub', 'SECONDHUB', 'active',
             'Second Admin', 'second@example.com', '2026-12-06')
    """)
    second_org = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("SECONDHUB",),
    ).fetchone()["id"]

    # Existing organisations must not receive an assumed owner.
    assert db.execute(
        "SELECT COUNT(*) FROM organisation_owners"
    ).fetchone()[0] == 0

    user_ids = {}

    for organisation_id, email in (
        (first_org, "first-admin@example.com"),
        (second_org, "second-admin@example.com"),
    ):
        db.execute("""
            INSERT INTO users (
                full_name, email, password_hash, role,
                created_at, organisation_id
            )
            VALUES (?, ?, 'hash', 'admin', '2026-12-06', ?)
        """, (email, email, organisation_id))

        user_ids[organisation_id] = db.execute(
            "SELECT id FROM users WHERE organisation_id=? AND email=?",
            (organisation_id, email),
        ).fetchone()["id"]

    first_user = user_ids[first_org]
    second_user = user_ids[second_org]

    # A user can validly own their own organisation.
    db.execute("""
        INSERT INTO organisation_owners
            (organisation_id, user_id, created_at)
        VALUES (?, ?, '2026-12-06')
    """, (first_org, first_user))

    assert db.execute("""
        SELECT user_id FROM organisation_owners
        WHERE organisation_id=?
    """, (first_org,)).fetchone()["user_id"] == first_user

    # A user from another organisation cannot be assigned as its owner.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO organisation_owners
                (organisation_id, user_id, created_at)
            VALUES (?, ?, '2026-12-06')
        """, (first_org, second_user))

    # One organisation cannot have two owners.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO organisation_owners
                (organisation_id, user_id, created_at)
            VALUES (?, ?, '2026-12-06')
        """, (first_org, first_user))

    # One user cannot own multiple organisations.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO organisation_owners
                (organisation_id, user_id, created_at)
            VALUES (?, ?, '2026-12-06')
        """, (second_org, first_user))

    # Re-running the migration must be safe.
    upgrade(db)


def test_quarterly_billing_preserves_existing_plans_and_subscriptions(db):
    from app.migrations.versions.v0016_quarterly_billing import upgrade

    db.execute("""
        CREATE TABLE subscription_plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            amount NUMERIC(14,2) NOT NULL CHECK(amount >= 0),
            currency TEXT NOT NULL DEFAULT 'UGX',
            billing_interval TEXT NOT NULL
                CHECK(billing_interval IN ('monthly', 'annual')),
            max_students INTEGER,
            max_staff INTEGER,
            storage_limit_mb INTEGER,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE TABLE subscriptions (
            id INTEGER PRIMARY KEY,
            plan_id INTEGER NOT NULL
                REFERENCES subscription_plans(id)
        )
    """)

    db.execute("""
        INSERT INTO subscription_plans
            (id, name, amount, billing_interval, created_at)
        VALUES (1, 'Legacy Monthly', 50000, 'monthly', '2026-12-01')
    """)

    db.execute("""
        INSERT INTO subscriptions (id, plan_id)
        VALUES (1, 1)
    """)
    db.commit()

    apply_migrations(
        db,
        [("0016", "Add quarterly billing", upgrade)],
    )

    monthly = db.execute(
        "SELECT * FROM subscription_plans WHERE id=1"
    ).fetchone()

    assert monthly["billing_interval"] == "monthly"
    assert monthly["amount"] == 50000

    subscription = db.execute(
        "SELECT * FROM subscriptions WHERE id=1"
    ).fetchone()
    assert subscription["plan_id"] == 1

    db.execute("""
        INSERT INTO subscription_plans
            (name, amount, billing_interval, created_at)
        VALUES ('New Quarterly', 125000, 'quarterly', '2026-12-06')
    """)
    db.commit()

    quarterly = db.execute(
        "SELECT * FROM subscription_plans WHERE name='New Quarterly'"
    ).fetchone()
    assert quarterly["billing_interval"] == "quarterly"

    with pytest.raises(Exception):
        db.execute("""
            INSERT INTO subscription_plans
                (name, amount, billing_interval, created_at)
            VALUES ('Invalid Weekly', 1000, 'weekly', '2026-12-06')
        """)
    db.rollback()

    assert db.execute("PRAGMA foreign_key_check").fetchall() == []



def _create_promotion_test_foundation(db):
    from app.migrations.versions.v0004_platform_foundation import upgrade

    upgrade(db)

    for code in ("PROMOORG1", "PROMOORG2"):
        db.execute(
            """
            INSERT INTO organisations
                (name, code, contact_name, contact_email, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                code,
                code,
                "Contact",
                f"{code.lower()}@example.com",
                "2026-12-06",
            ),
        )

    db.execute(
        """
        INSERT INTO subscription_plans
            (id, name, amount, currency, billing_interval, created_at)
        VALUES (1, 'Starter Quarterly', 125000, 'UGX', 'monthly', '2026-12-06')
        """
    )

    for organisation_id in (1, 2):
        db.execute(
            """
            INSERT INTO subscriptions
                (organisation_id, plan_id, created_at, updated_at)
            VALUES (?, 1, '2026-12-06', '2026-12-06')
            """,
            (organisation_id,),
        )

    db.commit()


def test_subscription_promotion_snapshots_are_backfilled(db):
    from app.migrations.versions.v0017_subscription_snapshots_promotions import (
        upgrade,
    )

    _create_promotion_test_foundation(db)
    upgrade(db)

    subscription = db.execute(
        """
        SELECT *
        FROM subscriptions
        WHERE organisation_id = 1
        """
    ).fetchone()

    assert subscription["plan_name_snapshot"] == "Starter Quarterly"
    assert subscription["amount_snapshot"] == 125000
    assert subscription["currency_snapshot"] == "UGX"
    assert subscription["billing_interval_snapshot"] == "monthly"
    assert subscription["discount_amount_snapshot"] == 0
    assert subscription["final_amount_snapshot"] == 125000
    assert subscription["discount_type_snapshot"] is None
    assert subscription["discount_value_snapshot"] is None

    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_promotion_campaign_constraints_and_code_uniqueness(db):
    from app.migrations.versions.v0017_subscription_snapshots_promotions import (
        upgrade,
    )

    _create_promotion_test_foundation(db)
    upgrade(db)

    db.execute(
        """
        INSERT INTO promotion_campaigns
            (name, method, discount_type, discount_value, code,
             starts_at, ends_at, created_at, updated_at)
        VALUES
            ('Holiday offer', 'code', 'percentage', 10, 'HOLIDAY10',
             '2026-12-01', '2027-01-01', '2026-12-06', '2026-12-06')
        """
    )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO promotion_campaigns
                (name, method, discount_type, discount_value, code,
                 starts_at, ends_at, created_at, updated_at)
            VALUES
                ('Duplicate code', 'code', 'fixed', 5000, 'holiday10',
                 '2026-12-01', '2027-01-01', '2026-12-06', '2026-12-06')
            """
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO promotion_campaigns
                (name, method, discount_type, discount_value, code,
                 starts_at, ends_at, created_at, updated_at)
            VALUES
                ('Invalid automatic', 'automatic', 'percentage', 10, 'HAS-CODE',
                 '2026-12-01', '2027-01-01', '2026-12-06', '2026-12-06')
            """
        )

    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            """
            INSERT INTO promotion_campaigns
                (name, method, discount_type, discount_value,
                 starts_at, ends_at, created_at, updated_at)
            VALUES
                ('Invalid percentage', 'automatic', 'percentage', 101,
                 '2026-12-01', '2027-01-01', '2026-12-06', '2026-12-06')
            """
        )

    db.rollback()


def test_promotion_redemptions_enforce_tenant_and_duplicate_safety(db):
    from app.migrations.versions.v0017_subscription_snapshots_promotions import (
        upgrade,
    )

    _create_promotion_test_foundation(db)
    upgrade(db)

    db.execute(
        """
        INSERT INTO promotion_campaigns
            (id, name, method, discount_type, discount_value,
             code, starts_at, ends_at, created_at, updated_at)
        VALUES
            (1, 'Holiday offer', 'code', 'percentage', 10,
             'HOLIDAY10', '2026-12-01', '2027-01-01',
             '2026-12-06', '2026-12-06')
        """
    )

    db.execute(
        """
        INSERT INTO promotion_plan_targets (campaign_id, plan_id)
        VALUES (1, 1)
        """
    )

    redemption = """
        INSERT INTO promotion_redemptions
            (campaign_id, organisation_id, subscription_id,
             discount_amount, final_amount, promotion_name_snapshot,
             promotion_code_snapshot, redeemed_at)
        VALUES (1, ?, ?, 12500, 112500, 'Holiday offer',
                'HOLIDAY10', '2026-12-06')
    """

    # Organisation 1 cannot redeem against organisation 2's subscription.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(redemption, (1, 2))

    db.execute(redemption, (1, 1))

    # The same campaign cannot be redeemed twice for one subscription.
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(redemption, (1, 1))

    assert db.execute(
        "SELECT COUNT(*) AS total FROM promotion_redemptions"
    ).fetchone()["total"] == 1

    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def _prepare_v0022_database(db):
    from app.migrations.versions.v0004_platform_foundation import (
        upgrade as create_platform_foundation,
    )
    from app.migrations.versions.v0015_organisation_owners import (
        upgrade as create_organisation_owners,
    )
    from app.migrations.versions.v0022_subscription_entitlements_and_terms import (
        upgrade as add_subscription_entitlements_and_terms,
    )

    create_platform_foundation(db)

    db.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            organisation_id INTEGER NOT NULL,
            UNIQUE (organisation_id, id)
        )
    """)

    for code in ("TERMSORG1", "TERMSORG2"):
        db.execute("""
            INSERT INTO organisations
                (name, code, contact_name, contact_email, created_at)
            VALUES (?, ?, 'Contact', ?, '2026-12-08T00:00:00Z')
        """, (code, code, f"{code.lower()}@example.test"))

    create_organisation_owners(db)

    db.execute("""
        INSERT INTO users (id, organisation_id)
        VALUES (101, 1), (202, 2)
    """)

    add_subscription_entitlements_and_terms(db)


def test_v0022_seeds_configurable_grace_period(db):
    _prepare_v0022_database(db)

    setting = db.execute("""
        SELECT setting_value
        FROM platform_settings
        WHERE setting_key='grace_period_days'
    """).fetchone()

    assert setting["setting_value"] == "7"

    db.execute("""
        UPDATE platform_settings
        SET setting_value='14'
        WHERE setting_key='grace_period_days'
    """)

    from app.migrations.versions.v0022_subscription_entitlements_and_terms import (
        upgrade,
    )
    upgrade(db)

    setting = db.execute("""
        SELECT setting_value
        FROM platform_settings
        WHERE setting_key='grace_period_days'
    """).fetchone()

    assert setting["setting_value"] == "14"


def test_v0022_records_terms_acceptance_for_correct_tenant(db):
    _prepare_v0022_database(db)

    db.execute("""
        INSERT INTO platform_terms_versions
            (version, terms_text, published_at, is_current)
        VALUES ('2026-12-v1', 'Published test terms',
                '2026-12-08T00:00:00Z', 1)
    """)

    db.execute("""
        INSERT INTO organisation_terms_acceptances
            (organisation_id, terms_version, accepted_by_user_id, accepted_at)
        VALUES (1, '2026-12-v1', 101, '2026-12-08T01:00:00Z')
    """)

    acceptance = db.execute("""
        SELECT organisation_id, terms_version,
               accepted_by_user_id, accepted_at
        FROM organisation_terms_acceptances
        WHERE organisation_id=1 AND terms_version='2026-12-v1'
    """).fetchone()

    assert acceptance["accepted_by_user_id"] == 101
    assert acceptance["accepted_at"] == "2026-12-08T01:00:00Z"


def test_v0022_rejects_acceptance_by_user_from_another_tenant(db):
    _prepare_v0022_database(db)

    db.execute("""
        INSERT INTO platform_terms_versions
            (version, terms_text, published_at, is_current)
        VALUES ('2026-12-v1', 'Published test terms',
                '2026-12-08T00:00:00Z', 1)
    """)

    with pytest.raises(sqlite3.IntegrityError):
        db.execute("""
            INSERT INTO organisation_terms_acceptances
                (organisation_id, terms_version,
                 accepted_by_user_id, accepted_at)
            VALUES (1, '2026-12-v1', 202, '2026-12-08T01:00:00Z')
        """)


def _prepare_v0023_database(db):
    from app.migrations.versions.v0023_subscription_student_entitlement_snapshot import (
        upgrade,
    )

    _prepare_v0022_database(db)

    db.execute("""
        INSERT INTO subscription_plans
            (id, name, amount, currency, billing_interval,
             max_students, created_at)
        VALUES
            (1, 'Limited Plan', 50000, 'UGX', 'monthly',
             500, '2026-12-09T00:00:00Z'),
            (2, 'Unlimited Plan', 100000, 'UGX', 'annual',
             NULL, '2026-12-09T00:00:00Z')
    """)

    db.execute("""
        INSERT INTO subscriptions
            (id, organisation_id, plan_id, status,
             created_at, updated_at)
        VALUES
            (1, 1, 1, 'active', '2026-12-09T00:00:00Z',
             '2026-12-09T00:00:00Z'),
            (2, 2, 2, 'active', '2026-12-09T00:00:00Z',
             '2026-12-09T00:00:00Z')
    """)

    upgrade(db)


def test_v0023_backfills_limited_and_unlimited_student_entitlements(db):
    _prepare_v0023_database(db)

    subscriptions = db.execute("""
        SELECT id, max_students_snapshot
        FROM subscriptions
        ORDER BY id
    """).fetchall()

    assert subscriptions[0]["max_students_snapshot"] == 500
    assert subscriptions[1]["max_students_snapshot"] is None


def test_v0023_rerun_preserves_historical_student_entitlement_snapshots(db):
    _prepare_v0023_database(db)

    # A later plan edit must not change what an existing subscription bought.
    db.execute("""
        UPDATE subscription_plans
        SET max_students=900
        WHERE id=1
    """)

    from app.migrations.versions.v0023_subscription_student_entitlement_snapshot import (
        upgrade,
    )

    upgrade(db)

    limited = db.execute("""
        SELECT max_students_snapshot
        FROM subscriptions
        WHERE id=1
    """).fetchone()

    unlimited = db.execute("""
        SELECT max_students_snapshot
        FROM subscriptions
        WHERE id=2
    """).fetchone()

    assert limited["max_students_snapshot"] == 500
    assert unlimited["max_students_snapshot"] is None

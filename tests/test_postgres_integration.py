import os
import uuid
from urllib.parse import urlparse

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import get_db, now


@pytest.fixture(scope="module")
def postgres_app():
    database_url = os.getenv("HSH_TEST_DATABASE_URL")

    if not database_url:
        pytest.skip("Set HSH_TEST_DATABASE_URL to run PostgreSQL integration tests.")

    parsed = urlparse(database_url)
    database_name = parsed.path.lstrip("/").lower()

    if parsed.hostname not in {"localhost", "127.0.0.1"}:
        pytest.fail("PostgreSQL integration tests only allow a local database.")

    if "test" not in database_name:
        pytest.fail("Database name must contain 'test' to prevent production testing.")

    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "postgres-integration-test-secret",
        "DATABASE_URL": database_url,
        "SEED_DEMO_DATA": False,
        "WTF_CSRF_ENABLED": False,
    })

    yield app


def test_platform_organisation_lifecycle_on_postgres(postgres_app):
    token = uuid.uuid4().hex[:12]
    email = f"platform-{token}@example.test"
    organisation_code = f"TEST-{token.upper()}"
    password = "StrongPlatformPassword123!"

    with postgres_app.app_context():
        db = get_db()
        assert db.is_postgres

        platform_audit_indexes = db.execute(
            """
            SELECT indexname, indexdef
            FROM pg_indexes
            WHERE schemaname = current_schema()
              AND indexname IN (
                  'idx_platform_audit_logs_actor',
                  'idx_platform_audit_logs_created_at'
              )
            """
        ).fetchall()

        index_definitions = {
            row["indexname"]: row["indexdef"]
            for row in platform_audit_indexes
        }

        assert "idx_platform_audit_logs_actor" in index_definitions
        assert "idx_platform_audit_logs_created_at" in index_definitions
        assert "(actor_admin_id)" in index_definitions[
            "idx_platform_audit_logs_actor"
        ]
        assert "(created_at)" in index_definitions[
            "idx_platform_audit_logs_created_at"
        ]

        ownership_columns = db.execute(
            """
            SELECT table_name, is_nullable
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name IN ('users', 'classes', 'subjects', 'audit_logs')
              AND column_name = 'organisation_id'
            """
        ).fetchall()

        ownership_constraints = {
            row["table_name"]: row["is_nullable"]
            for row in ownership_columns
        }

        assert ownership_constraints == {
            "users": "NO",
            "classes": "NO",
            "subjects": "NO",
            "audit_logs": "NO",
        }

        db.execute(
            """
            INSERT INTO platform_admins
                (full_name, email, password_hash, is_active,
                 must_change_password, created_at)
            VALUES (?, ?, ?, 1, 0, ?)
            """,
            (
                "PostgreSQL Integration Admin",
                email,
                generate_password_hash(password),
                now(),
            ),
        )
        admin = db.execute(
            "SELECT id FROM platform_admins WHERE email=?",
            (email,),
        ).fetchone()
        admin_id = admin["id"]

        db.execute(
            """
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'pending', ?, ?, ?)
            """,
            (
                "PostgreSQL Integration Organisation",
                organisation_code,
                "Integration Contact",
                email,
                now(),
            ),
        )
        organisation = db.execute(
            "SELECT id FROM organisations WHERE code=?",
            (organisation_code,),
        ).fetchone()
        organisation_id = organisation["id"]
        db.commit()

    client = postgres_app.test_client()

    try:
        # Platform routes must reject unauthenticated access.
        response = client.get("/platform/organisations")
        assert response.status_code == 302
        assert "/platform/login" in response.headers["Location"]

        # Authenticate through the real platform login route.
        response = client.post(
            "/platform/login",
            data={"email": email, "password": password},
        )
        assert response.status_code == 302
        assert "/platform/dashboard" in response.headers["Location"]

        with postgres_app.app_context():
            db = get_db()
            session_count = db.execute(
                "SELECT COUNT(*) AS total FROM platform_sessions WHERE admin_id=?",
                (admin_id,),
            ).fetchone()["total"]
            assert session_count == 1

        response = client.get("/platform/organisations")
        assert response.status_code == 200
        assert organisation_code.encode() in response.data

        # Approve the pending organisation.
        response = client.post(
            f"/platform/organisations/{organisation_id}/approve"
        )
        assert response.status_code == 302

        with postgres_app.app_context():
            db = get_db()
            organisation = db.execute(
                "SELECT status, approved_at, approved_by "
                "FROM organisations WHERE id=?",
                (organisation_id,),
            ).fetchone()
            assert organisation["status"] == "active"
            assert organisation["approved_at"] is not None
            assert organisation["approved_by"] == admin_id

        # Suspend the active organisation.
        response = client.post(
            f"/platform/organisations/{organisation_id}/suspend"
        )
        assert response.status_code == 302

        with postgres_app.app_context():
            db = get_db()
            organisation = db.execute(
                "SELECT status, suspended_at FROM organisations WHERE id=?",
                (organisation_id,),
            ).fetchone()
            assert organisation["status"] == "suspended"
            assert organisation["suspended_at"] is not None

        # Reactivate the suspended organisation.
        response = client.post(
            f"/platform/organisations/{organisation_id}/reactivate"
        )
        assert response.status_code == 302

        with postgres_app.app_context():
            db = get_db()
            organisation = db.execute(
                "SELECT status, suspended_at FROM organisations WHERE id=?",
                (organisation_id,),
            ).fetchone()
            assert organisation["status"] == "active"
            assert organisation["suspended_at"] is None

            audit_actions = db.execute(
                """
                SELECT action FROM platform_audit_logs
                WHERE actor_admin_id=? AND target_id=?
                ORDER BY id
                """,
                (admin_id, str(organisation_id)),
            ).fetchall()

            assert [item["action"] for item in audit_actions] == [
                "organisation_approve",
                "organisation_suspend",
                "organisation_reactivate",
            ]

        # Logout must revoke the stored platform session.
        response = client.post("/platform/logout")
        assert response.status_code == 302
        assert "/platform/login" in response.headers["Location"]

        with postgres_app.app_context():
            db = get_db()
            remaining_sessions = db.execute(
                "SELECT COUNT(*) AS total FROM platform_sessions WHERE admin_id=?",
                (admin_id,),
            ).fetchone()["total"]
            assert remaining_sessions == 0

    finally:
        with postgres_app.app_context():
            db = get_db()
            db.execute(
                "DELETE FROM platform_audit_logs WHERE actor_admin_id=?",
                (admin_id,),
            )
            db.execute(
                "DELETE FROM organisations WHERE id=?",
                (organisation_id,),
            )
            db.execute(
                "DELETE FROM platform_admins WHERE id=?",
                (admin_id,),
            )
            db.commit()


def test_organisation_owners_enforce_tenant_relationships_on_postgres(
    postgres_app,
):
    from psycopg.errors import ForeignKeyViolation, UniqueViolation

    token = uuid.uuid4().hex[:12]
    organisations = []
    users = []

    with postgres_app.app_context():
        db = get_db()
        assert db.is_postgres

        try:
            # Create two independent organisations.
            for number in (1, 2):
                code = f"OWNER-{number}-{token.upper()}"
                email = f"owner-{number}-{token}@example.test"

                db.execute(
                    """
                    INSERT INTO organisations
                        (name, code, status, contact_name,
                         contact_email, created_at)
                    VALUES (?, ?, 'active', ?, ?, ?)
                    """,
                    (
                        f"Owner Test Organisation {number}",
                        code,
                        f"Owner {number}",
                        email,
                        now(),
                    ),
                )

                organisation_id = db.execute(
                    "SELECT id FROM organisations WHERE code=?",
                    (code,),
                ).fetchone()["id"]

                organisations.append(organisation_id)

                db.execute(
                    """
                    INSERT INTO users
                        (full_name, email, password_hash, role,
                         created_at, organisation_id)
                    VALUES (?, ?, ?, 'admin', ?, ?)
                    """,
                    (
                        f"Owner {number}",
                        email,
                        generate_password_hash(
                            "OwnerTestPassword123!"
                        ),
                        now(),
                        organisation_id,
                    ),
                )

                user_id = db.execute(
                    """
                    SELECT id FROM users
                    WHERE organisation_id=? AND email=?
                    """,
                    (organisation_id, email),
                ).fetchone()["id"]

                users.append(user_id)

            db.commit()

            first_org, second_org = organisations
            first_user, second_user = users

            # Add a second admin to the first organisation.
            extra_email = f"owner-extra-{token}@example.test"
            db.execute(
                "INSERT INTO users "
                "(full_name, email, password_hash, role, created_at, organisation_id) "
                "VALUES (?, ?, ?, 'admin', ?, ?)",
                (
                    "Additional Owner Test User",
                    extra_email,
                    generate_password_hash("OwnerTestPassword123!"),
                    now(),
                    first_org,
                ),
            )
            extra_first_user = db.execute(
                "SELECT id FROM users WHERE organisation_id=? AND email=?",
                (first_org, extra_email),
            ).fetchone()["id"]
            users.append(extra_first_user)
            db.commit()

            # A valid same-organisation owner must be accepted.
            db.execute(
                """
                INSERT INTO organisation_owners
                    (organisation_id, user_id, created_at)
                VALUES (?, ?, ?)
                """,
                (first_org, first_user, now()),
            )
            db.commit()

            owner = db.execute(
                """
                SELECT user_id FROM organisation_owners
                WHERE organisation_id=?
                """,
                (first_org,),
            ).fetchone()

            assert owner["user_id"] == first_user

            def assert_constraint_rejects(exception_type, organisation_id, user_id):
                # A savepoint keeps PostgreSQL's transaction usable after
                # an expected constraint violation.
                db.execute("SAVEPOINT owner_constraint_check")

                try:
                    with pytest.raises(exception_type):
                        db.execute(
                            """
                            INSERT INTO organisation_owners
                                (organisation_id, user_id, created_at)
                            VALUES (?, ?, ?)
                            """,
                            (organisation_id, user_id, now()),
                        )
                finally:
                    db.execute(
                        "ROLLBACK TO SAVEPOINT owner_constraint_check"
                    )
                    db.execute(
                        "RELEASE SAVEPOINT owner_constraint_check"
                    )

 # A user from another organisation must be rejected.
            assert_constraint_rejects(
                ForeignKeyViolation,
                second_org,
                extra_first_user,
            )
            # An organisation cannot have two owners.
            assert_constraint_rejects(
                UniqueViolation,
                first_org,
                extra_first_user,
            )

        finally:
            # Remove only the records created by this test.
            if organisations:
                db.execute(
                    """
                    DELETE FROM organisation_owners
                    WHERE organisation_id = ANY(?)
                    """,
                    (organisations,),
                )

            if users:
                db.execute(
                    "DELETE FROM users WHERE id = ANY(?)",
                    (users,),
                )

            if organisations:
                db.execute(
                    "DELETE FROM organisations WHERE id = ANY(?)",
                    (organisations,),
                )

            db.commit()

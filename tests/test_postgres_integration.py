import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import uuid
from urllib.parse import urlparse

import pytest
import pyotp
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import get_db, now
from app.platform_mfa import decrypt_mfa_secret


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
        "PUBLIC_BASE_URL": "https://hub.example.test",
        "MFA_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
    })

    yield app


def test_platform_organisation_lifecycle_on_postgres(postgres_app):
    token = uuid.uuid4().hex[:12]
    email = f"platform-{token}@example.test"
    organisation_code = f"TEST-{token.upper()}"
    password = "StrongPlatformPassword123!"
    owner_id = None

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

        # Create the inactive tenant administrator and ownership link
        # exactly as the public registration workflow does.
        db.execute(
            """
            INSERT INTO users
                (organisation_id, full_name, email, phone, password_hash,
                 role, is_active, must_change_password, created_at)
            VALUES (?, ?, ?, ?, ?, 'admin', 0, 0, ?)
            """,
            (
                organisation_id,
                "Integration Contact",
                email,
                None,
                generate_password_hash(password),
                now(),
            ),
        )
        owner = db.execute(
            "SELECT id FROM users WHERE organisation_id=? AND email=?",
            (organisation_id, email),
        ).fetchone()
        owner_id = owner["id"]

        db.execute(
            """
            INSERT INTO organisation_owners
                (organisation_id, user_id, created_at)
            VALUES (?, ?, ?)
            """,
            (organisation_id, owner_id, now()),
        )
        db.commit()

    client = postgres_app.test_client()

    try:
        # Platform routes must reject unauthenticated access.
        response = client.get("/platform/organisations")
        assert response.status_code == 302
        assert "/platform/login" in response.headers["Location"]

        # Password authentication must lead to mandatory MFA enrollment.
        response = client.post(
            "/platform/login",
            data={"email": email, "password": password},
        )
        assert response.status_code == 302
        assert "/platform/mfa/setup" in response.headers["Location"]

        # Visit the real setup route to create the encrypted pending secret.
        response = client.get("/platform/mfa/setup")
        assert response.status_code == 200

        # Read the encrypted secret from PostgreSQL and decrypt it using
        # the test application's temporary MFA encryption key.
        with postgres_app.app_context():
            db = get_db()
            admin_mfa = db.execute(
                """
                SELECT mfa_enabled, mfa_pending_secret_encrypted
                FROM platform_admins
                WHERE id=?
                """,
                (admin_id,),
            ).fetchone()

            assert admin_mfa["mfa_enabled"] == 0
            assert admin_mfa["mfa_pending_secret_encrypted"]

            test_secret = decrypt_mfa_secret(
                admin_mfa["mfa_pending_secret_encrypted"]
            )

        # Generate a valid test authenticator code and submit it through
        # the actual MFA enrollment route.
        test_code = pyotp.TOTP(test_secret).now()
        response = client.post(
            "/platform/mfa/setup",
            data={"code": test_code},
        )
        assert response.status_code == 200

        with postgres_app.app_context():
            db = get_db()

            admin_mfa = db.execute(
                """
                SELECT mfa_enabled, mfa_verified_at,
                       mfa_pending_secret_encrypted
                FROM platform_admins
                WHERE id=?
                """,
                (admin_id,),
            ).fetchone()

            assert admin_mfa["mfa_enabled"] == 1
            assert admin_mfa["mfa_verified_at"] is not None
            assert admin_mfa["mfa_pending_secret_encrypted"] is None

            recovery_count = db.execute(
                """
                SELECT COUNT(*) AS total
                FROM platform_mfa_recovery_codes
                WHERE admin_id=?
                """,
                (admin_id,),
            ).fetchone()["total"]
            assert recovery_count == 10

            session_count = db.execute(
                """
                SELECT COUNT(*) AS total
                FROM platform_sessions
                WHERE admin_id=?
                """,
                (admin_id,),
            ).fetchone()["total"]
            assert session_count == 1

        # The authenticated session must now permit access.

        response = client.get("/platform/organisations")
        assert response.status_code == 200
        assert organisation_code.encode() in response.data

        # Verify Platform Super Admin activity tracking on PostgreSQL.
        import hashlib

        with client.session_transaction() as flask_session:
            platform_token = flask_session["platform_session_token"]

        token_hash = hashlib.sha256(platform_token.encode()).hexdigest()
        stale_last_seen = "2000-01-01T00:00:00+00:00"

        with postgres_app.app_context():
            db = get_db()
            db.execute(
                """
                UPDATE platform_sessions
                SET last_seen_at = ?
                WHERE admin_id = ? AND session_token_hash = ?
                """,
                (stale_last_seen, admin_id, token_hash),
            )
            db.commit()

            original_session = db.execute(
                """
                SELECT expires_at FROM platform_sessions
                WHERE admin_id = ? AND session_token_hash = ?
                """,
                (admin_id, token_hash),
            ).fetchone()
            original_expiry = original_session["expires_at"]

        # An authenticated request must refresh the activity timestamp.
        response = client.get("/platform/organisations")
        assert response.status_code == 200

        with postgres_app.app_context():
            db = get_db()
            refreshed_session = db.execute(
                """
                SELECT last_seen_at, expires_at FROM platform_sessions
                WHERE admin_id = ? AND session_token_hash = ?
                """,
                (admin_id, token_hash),
            ).fetchone()

            assert str(refreshed_session["last_seen_at"])[:4] != "2000"
            assert refreshed_session["expires_at"] == original_expiry
            refreshed_last_seen = refreshed_session["last_seen_at"]

        # A second request within five minutes must not update it again.
        response = client.get("/platform/organisations")
        assert response.status_code == 200

        with postgres_app.app_context():
            db = get_db()
            throttled_session = db.execute(
                """
                SELECT last_seen_at, expires_at FROM platform_sessions
                WHERE admin_id = ? AND session_token_hash = ?
                """,
                (admin_id, token_hash),
            ).fetchone()

            assert throttled_session["last_seen_at"] == refreshed_last_seen
            assert throttled_session["expires_at"] == original_expiry

        # Approve the pending organisation and verify the one-time
        # owner invitation, matching the real approval workflow.
        import hashlib
        import re

        response = client.post(
            f"/platform/organisations/{organisation_id}/approve"
        )
        assert response.status_code == 200
        assert b"Organisation approved" in response.data
        assert b"Private owner invitation link" in response.data

        invitation_match = re.search(
            rb"https://hub\.example\.test/setup-owner#([A-Za-z0-9_-]+)",
            response.data,
        )
        assert invitation_match is not None
        invitation_token = invitation_match.group(1).decode("ascii")
        invitation_hash = hashlib.sha256(
            invitation_token.encode("utf-8")
        ).hexdigest()

        with postgres_app.app_context():
            db = get_db()

            owner = db.execute(
                """
                SELECT is_active FROM users
                WHERE id=? AND organisation_id=?
                """,
                (owner_id, organisation_id),
            ).fetchone()
            assert owner is not None
            assert owner["is_active"] == 0

            invitation = db.execute(
                """
                SELECT token_hash, created_at, expires_at, used_at, revoked_at
                FROM organisation_owner_invitations
                WHERE organisation_id=? AND user_id=?
                """,
                (organisation_id, owner_id),
            ).fetchone()

            assert invitation is not None
            assert invitation["token_hash"] == invitation_hash
            assert invitation_token not in invitation["token_hash"]
            assert invitation["expires_at"] > invitation["created_at"]
            assert invitation["used_at"] is None
            assert invitation["revoked_at"] is None

            approval_audit = db.execute(
                """
                SELECT details FROM platform_audit_logs
                WHERE action='organisation_approve'
                  AND target_type='organisation'
                  AND target_id=?
                """,
                (str(organisation_id),),
            ).fetchone()

            invitation_audit = db.execute(
                """
                SELECT details FROM platform_audit_logs
                WHERE action='owner_invitation_created'
                  AND target_id=?
                """,
                (str(owner_id),),
            ).fetchone()

            assert approval_audit is not None
            assert invitation_audit is not None
            assert invitation_token not in approval_audit["details"]
            assert invitation_token not in invitation_audit["details"]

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
                "DELETE FROM organisation_owners WHERE organisation_id=?",
                (organisation_id,),
            )
            if owner_id is not None:
                db.execute(
                    "DELETE FROM users WHERE id=? AND organisation_id=?",
                    (owner_id, organisation_id),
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



def test_platform_auth_throttle_is_atomic_and_persistent_on_postgres(
    postgres_app,
):
    from app.auth import (
        _platform_auth_buckets,
        clear_platform_auth_failures,
        platform_auth_is_locked,
        record_platform_auth_failure,
    )

    identity = f"postgres-concurrency-{uuid.uuid4().hex}@example.test"
    remote_ip = "198.51.100.77"
    workers = 8
    barrier = Barrier(workers)

    def record_failure():
        # Each worker receives its own Flask context and PostgreSQL connection.
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                barrier.wait(timeout=15)
                record_platform_auth_failure("password", identity)

    try:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(record_failure)
                for _ in range(workers)
            ]

            for future in futures:
                future.result(timeout=30)

        # Inspect the persisted counters from a new database connection.
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                buckets = _platform_auth_buckets("password", identity)
                db = get_db()

                for bucket_hash, threshold in buckets:
                    record = db.execute(
                        """
                        SELECT failed_attempts, locked_until
                        FROM platform_auth_throttles
                        WHERE bucket_hash = ? AND purpose = ?
                        """,
                        (bucket_hash, "password"),
                    ).fetchone()

                    assert record is not None
                    assert record["failed_attempts"] == workers

                    if workers >= threshold:
                        assert record["locked_until"] is not None
                    else:
                        assert record["locked_until"] is None

                assert platform_auth_is_locked("password", identity)

        # Verify the lock remains visible from another fresh connection.
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                assert platform_auth_is_locked("password", identity)

    finally:
        # Remove only this test's unique throttle buckets.
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                clear_platform_auth_failures("password", identity)


def test_platform_auth_purposes_are_isolated_and_cleared_on_postgres(
    postgres_app,
):
    from app.auth import (
        _platform_auth_buckets,
        clear_platform_auth_failures,
        platform_auth_is_locked,
        record_platform_auth_failure,
    )

    identity = f"postgres-purpose-{uuid.uuid4().hex}@example.test"
    remote_ip = "198.51.100.88"
    purposes = ("password", "mfa", "mfa_enrollment")

    try:
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                # Five password failures lock only the password purpose.
                for _ in range(5):
                    record_platform_auth_failure("password", identity)

                assert platform_auth_is_locked("password", identity)
                assert not platform_auth_is_locked("mfa", identity)
                assert not platform_auth_is_locked(
                    "mfa_enrollment", identity
                )

                # Failures for MFA verification must not alter password
                # or enrollment counters.
                for _ in range(5):
                    record_platform_auth_failure("mfa", identity)

                assert platform_auth_is_locked("mfa", identity)
                assert platform_auth_is_locked("password", identity)
                assert not platform_auth_is_locked(
                    "mfa_enrollment", identity
                )

                # Successful MFA verification clears only its own purpose.
                clear_platform_auth_failures("mfa", identity)

                assert not platform_auth_is_locked("mfa", identity)
                assert platform_auth_is_locked("password", identity)

                # Clear password and confirm enrollment remains independent.
                clear_platform_auth_failures("password", identity)
                assert not platform_auth_is_locked("password", identity)

                for _ in range(5):
                    record_platform_auth_failure(
                        "mfa_enrollment", identity
                    )

                assert platform_auth_is_locked(
                    "mfa_enrollment", identity
                )

                # Inspect the persisted rows, not just the helper results.
                db = get_db()
                for purpose in purposes:
                    expected = (
                        0 if purpose in ("password", "mfa") else 2
                    )
                    hashes = [
                        bucket_hash
                        for bucket_hash, _threshold
                        in _platform_auth_buckets(purpose, identity)
                    ]
                    count = db.execute(
                        """
                        SELECT COUNT(*) AS total
                        FROM platform_auth_throttles
                        WHERE purpose = ?
                          AND bucket_hash IN (?, ?)
                        """,
                        (purpose, *hashes),
                    ).fetchone()["total"]

                    assert count == expected

                db.commit()

    finally:
        with postgres_app.app_context():
            with postgres_app.test_request_context(
                "/platform/login",
                environ_base={"REMOTE_ADDR": remote_ip},
            ):
                for purpose in purposes:
                    clear_platform_auth_failures(purpose, identity)


def test_owner_invitation_generates_id_on_postgres(postgres_app):
    token = uuid.uuid4().hex
    email = f"seq-{token}@example.test"
    code = f"SEQ-{token.upper()}"
    stamp = now()

    with postgres_app.app_context():
        db = get_db()
        assert db.is_postgres
        admin_id = org_id = user_id = None

        try:
            db.execute(
                "INSERT INTO platform_admins "
                "(full_name,email,password_hash,is_active,must_change_password,created_at) "
                "VALUES (?,?,?,?,?,?)",
                ("Sequence Test", email, "test-hash", 1, 0, stamp),
            )
            admin_id = db.execute(
                "SELECT id FROM platform_admins WHERE email=?", (email,)
            ).fetchone()["id"]

            db.execute(
                "INSERT INTO organisations "
                "(name,code,status,contact_name,contact_email,created_at) "
                "VALUES (?,?, 'active',?,?,?)",
                ("Sequence Test", code, "Contact", email, stamp),
            )
            org_id = db.execute(
                "SELECT id FROM organisations WHERE code=?", (code,)
            ).fetchone()["id"]

            owner_email = f"owner-{token}@example.test"
            db.execute(
                "INSERT INTO users "
                "(full_name,email,password_hash,role,is_active,created_at,organisation_id) "
                "VALUES (?,?,?,'admin',0,?,?)",
                ("Sequence Owner", owner_email, "test-hash", stamp, org_id),
            )
            user_id = db.execute(
                "SELECT id FROM users WHERE organisation_id=? AND email=?",
                (org_id, owner_email),
            ).fetchone()["id"]

            invitation_hash = f"test-{token}"
            db.execute(
                "INSERT INTO organisation_owner_invitations "
                "(organisation_id,user_id,token_hash,created_by,created_at,expires_at) "
                "VALUES (?,?,?,?,?,?)",
                (org_id, user_id, invitation_hash, admin_id, stamp,
                 "2099-01-01T00:00:00Z"),
            )
            invitation = db.execute(
                "SELECT id FROM organisation_owner_invitations WHERE token_hash=?",
                (invitation_hash,),
            ).fetchone()

            assert invitation is not None
            assert invitation["id"] > 0
            db.commit()
        finally:
            db.rollback()
            if org_id is not None:
                db.execute(
                    "DELETE FROM organisation_owner_invitations WHERE organisation_id=?",
                    (org_id,),
                )
                db.execute("DELETE FROM users WHERE organisation_id=?", (org_id,))
                db.execute("DELETE FROM organisations WHERE id=?", (org_id,))
            if admin_id is not None:
                db.execute("DELETE FROM platform_admins WHERE id=?", (admin_id,))
            db.commit()

from werkzeug.security import check_password_hash
import re
import hashlib
import time

import pyotp
import pytest
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from app import create_app
from app.auth import complete_platform_login, platform_login
from app.db import get_db, now
from app.platform_mfa import activate_mfa, start_mfa_setup


TEST_MFA_KEY = Fernet.generate_key().decode()
TEST_PASSWORD = "Control-Centre-Test-Password-123"


@pytest.fixture()
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "platform-control-centre.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
        "WTF_CSRF_ENABLED": False,
    })


@pytest.fixture()
def admin_id(app):
    with app.app_context():
        db = get_db()
        db.execute("""
            INSERT INTO platform_admins
                (full_name, email, password_hash, is_active,
                 must_change_password, created_at)
            VALUES (?, ?, ?, 1, 0, ?)
        """, (
            "Control Centre Admin",
            "control-admin@example.com",
            generate_password_hash(TEST_PASSWORD),
            now(),
        ))
        db.commit()
        return db.execute(
            "SELECT id FROM platform_admins WHERE email=?",
            ("control-admin@example.com",)
        ).fetchone()["id"]


def add_admin(app, name, email, active=1):
    with app.app_context():
        db = get_db()
        db.execute("""
            INSERT INTO platform_admins
                (full_name, email, password_hash, is_active,
                 must_change_password, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
        """, (
            name, email, generate_password_hash(TEST_PASSWORD),
            active, now(),
        ))
        db.commit()
        return db.execute(
            "SELECT id FROM platform_admins WHERE email=?",
            (email,)
        ).fetchone()["id"]


def authenticated_client(app, admin_id):
    # Complete the real password + TOTP verification flow.
    with app.app_context():
        setup = start_mfa_setup(admin_id)
        code = pyotp.TOTP(setup["secret"]).now()
        assert activate_mfa(admin_id, code)

    client = app.test_client()

    with app.test_request_context("/platform/login"):
        assert platform_login(
            "control-admin@example.com",
            TEST_PASSWORD,
        )
        from flask import session

        session["pending_platform_mfa_verified_at"] = int(time.time())
        assert complete_platform_login(admin_id)
        authenticated_session = dict(session)

    with client.session_transaction() as client_session:
        client_session.update(authenticated_session)

    return client


def test_platform_administrator_page_requires_authentication(app):
    response = app.test_client().get("/platform/administrators")
    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]


def test_platform_audit_page_requires_authentication(app):
    response = app.test_client().get("/platform/audit")
    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]



def test_subscription_page_requires_platform_authentication(app):
    response = app.test_client().get("/platform/subscriptions")

    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]


def test_subscription_page_is_read_only_and_preserves_purchase_terms(
    app, admin_id
):
    with app.app_context():
        db = get_db()

        plan = db.execute("""
            SELECT id FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()

        assert plan is not None, "Expected seeded Professional plan."

        db.execute("""
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
        """, (
            "Subscription Test School",
            "SUB-TEST-001",
            "Test Owner",
            "owner@subtest.example",
            now(),
        ))

        db.execute("""
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
        """, (
            "School Without Subscription",
            "SUB-TEST-002",
            "Second Owner",
            "second@subtest.example",
            now(),
        ))

        organisation_id = db.execute("""
            SELECT id FROM organisations WHERE code = ?
        """, ("SUB-TEST-001",)).fetchone()["id"]

        db.execute("""
            INSERT INTO subscriptions (
                organisation_id, plan_id, status,
                starts_at, ends_at, grace_ends_at,
                created_at, updated_at,
                plan_name_snapshot, amount_snapshot,
                currency_snapshot, billing_interval_snapshot,
                discount_amount_snapshot, final_amount_snapshot
            )
            VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            organisation_id,
            plan["id"],
            now(),
            "2027-03-09",
            "2027-03-16",
            now(),
            now(),
            "Historic Professional Plan",
            250000,
            "UGX",
            "quarterly",
            25000,
            225000,
        ))
        db.commit()

        before_subscriptions = [
            tuple(row)
            for row in db.execute("""
                SELECT id, organisation_id, status,
                       amount_snapshot, final_amount_snapshot
                FROM subscriptions ORDER BY id
            """).fetchall()
        ]
        before_payments = [
            tuple(row)
            for row in db.execute("""
                SELECT id, organisation_id, subscription_id,
                       amount, status
                FROM subscription_payments ORDER BY id
            """).fetchall()
        ]

    client = authenticated_client(app, admin_id)
    response = client.get("/platform/subscriptions")

    assert response.status_code == 200
    assert b"Configured subscription plans" in response.data
    assert b"Professional (Quarterly)" in response.data
    assert b"Subscription Test School" in response.data
    assert b"School Without Subscription" in response.data
    assert b"No subscription" in response.data
    assert b"Historic Professional Plan" in response.data
    assert b"250,000.00" in response.data
    assert b"225,000.00" in response.data
    assert b"read-only" in response.data

    with app.app_context():
        db = get_db()

        after_subscriptions = [
            tuple(row)
            for row in db.execute("""
                SELECT id, organisation_id, status,
                       amount_snapshot, final_amount_snapshot
                FROM subscriptions ORDER BY id
            """).fetchall()
        ]
        after_payments = [
            tuple(row)
            for row in db.execute("""
                SELECT id, organisation_id, subscription_id,
                       amount, status
                FROM subscription_payments ORDER BY id
            """).fetchall()
        ]

    assert after_subscriptions == before_subscriptions
    assert after_payments == before_payments


def test_administrator_page_renders_for_mfa_authenticated_admin(app, admin_id):
    client = authenticated_client(app, admin_id)

    response = client.get("/platform/administrators")

    assert response.status_code == 200
    assert b"Platform Administrators" in response.data
    assert b"control-admin@example.com" in response.data


def test_deactivation_revokes_target_sessions_and_writes_audit(
    app, admin_id
):
    target_id = add_admin(
        app, "Second Admin", "second-admin@example.com"
    )
    client = authenticated_client(app, admin_id)

    token_hash = hashlib.sha256(b"target-session-token").hexdigest()
    with app.app_context():
        db = get_db()
        db.execute("""
            INSERT INTO platform_sessions
                (admin_id, session_token_hash, created_at, last_seen_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
        """, (target_id, token_hash, now(), now(), "2099-01-01T00:00:00Z"))
        db.commit()

    response = client.post(
        f"/platform/administrators/{target_id}/deactivate"
    )

    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        target = db.execute(
            "SELECT is_active FROM platform_admins WHERE id=?",
            (target_id,)
        ).fetchone()
        sessions = db.execute(
            "SELECT COUNT(*) AS total FROM platform_sessions WHERE admin_id=?",
            (target_id,)
        ).fetchone()["total"]
        audit = db.execute("""
            SELECT action, target_type, target_id
            FROM platform_audit_logs
            WHERE target_type='platform_admin' AND target_id=?
            ORDER BY id DESC LIMIT 1
        """, (str(target_id),)).fetchone()

        assert target["is_active"] == 0
        assert sessions == 0
        assert audit["action"] == "platform_admin_deactivated"
        assert audit["target_type"] == "platform_admin"
        assert audit["target_id"] == str(target_id)


def test_administrator_cannot_deactivate_self(app, admin_id):
    client = authenticated_client(app, admin_id)

    response = client.post(
        f"/platform/administrators/{admin_id}/deactivate"
    )

    assert response.status_code == 302

    with app.app_context():
        active = get_db().execute(
            "SELECT is_active FROM platform_admins WHERE id=?",
            (admin_id,)
        ).fetchone()["is_active"]
        assert active == 1


def test_last_active_administrator_cannot_be_deactivated(app, admin_id):
    client = authenticated_client(app, admin_id)

    response = client.post(
        f"/platform/administrators/{admin_id + 100}/deactivate"
    )
    assert response.status_code == 404

    # The authenticated administrator cannot deactivate themselves either.
    response = client.post(
        f"/platform/administrators/{admin_id}/deactivate"
    )
    assert response.status_code == 302

    with app.app_context():
        active_count = get_db().execute(
            "SELECT COUNT(*) AS total FROM platform_admins WHERE is_active=1"
        ).fetchone()["total"]
        assert active_count == 1


def test_inactive_administrator_can_be_activated(app, admin_id):
    target_id = add_admin(
        app, "Inactive Admin", "inactive-admin@example.com", active=0
    )
    client = authenticated_client(app, admin_id)

    response = client.post(
        f"/platform/administrators/{target_id}/activate"
    )
    assert response.status_code == 302

    with app.app_context():
        target = get_db().execute(
            "SELECT is_active FROM platform_admins WHERE id=?",
            (target_id,)
        ).fetchone()
        audit = get_db().execute("""
            SELECT action FROM platform_audit_logs
            WHERE target_type='platform_admin' AND target_id=?
            ORDER BY id DESC LIMIT 1
        """, (str(target_id),)).fetchone()

        assert target["is_active"] == 1
        assert audit["action"] == "platform_admin_activated"


def test_audit_page_searches_action_and_actor(app, admin_id):
    client = authenticated_client(app, admin_id)

    with app.app_context():
        db = get_db()
        db.execute("""
            INSERT INTO platform_audit_logs
                (actor_admin_id, action, target_type, target_id,
                 details, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            admin_id, "security_review_completed", "security",
            "review-01", "Quarterly security review", now(),
        ))
        db.commit()

    response = client.get("/platform/audit?q=security_review_completed")

    assert response.status_code == 200
    assert b"security_review_completed" in response.data
    assert b"Quarterly security review" in response.data

    response = client.get("/platform/audit?q=not-a-real-audit-entry")
    assert response.status_code == 200
    assert b"No audit records found" in response.data


def test_audit_page_is_read_only(app, admin_id):
    client = authenticated_client(app, admin_id)

    response = client.post("/platform/audit")

    assert response.status_code == 405


def test_administrator_action_rejects_missing_csrf_token(app, admin_id):
    app.config["WTF_CSRF_ENABLED"] = True
    client = authenticated_client(app, admin_id)
    target_id = add_admin(
        app, "CSRF Target", "csrf-target@example.com"
    )

    response = client.post(
        f"/platform/administrators/{target_id}/deactivate"
    )

    assert response.status_code == 400

    with app.app_context():
        active = get_db().execute(
            "SELECT is_active FROM platform_admins WHERE id=?",
            (target_id,)
        ).fetchone()["is_active"]
        assert active == 1


def test_audit_pagination_shows_50_records_and_preserves_search(
    app, admin_id
):
    client = authenticated_client(app, admin_id)

    with app.app_context():
        db = get_db()
        for index in range(55):
            db.execute("""
                INSERT INTO platform_audit_logs
                    (actor_admin_id, action, target_type, target_id,
                     details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                admin_id,
                f"pagination_test_{index:02d}",
                "pagination_test",
                str(index),
                f"Pagination test record {index}",
                now(),
            ))
        db.commit()

    first_page = client.get("/platform/audit?q=pagination_test")

    assert first_page.status_code == 200
    assert b"Page 1 / 2" in first_page.data
    assert first_page.data.count(b"pagination_test_") == 50
    assert b"pagination_test_54" in first_page.data
    assert b"pagination_test_00" not in first_page.data
    assert b"q=pagination_test" in first_page.data
    assert b"page=2" in first_page.data

    second_page = client.get(
        "/platform/audit?q=pagination_test&page=2"
    )

    assert second_page.status_code == 200
    assert b"Page 2 / 2" in second_page.data
    assert second_page.data.count(b"pagination_test_") == 5
    assert b"pagination_test_00" in second_page.data
    assert b"pagination_test_54" not in second_page.data
    assert b"page=1" in second_page.data


def test_organisation_approval_owner_password_setup_and_invitation_replay(
    app, admin_id
):
    app.config["PUBLIC_BASE_URL"] = "https://hub.example.test"
    client = app.test_client()

    registration = client.post("/register", data={
        "organisation_name": "Invitation Flow Academy",
        "contact_name": "Invitation Flow Owner",
        "email": "invitation-owner@example.com",
        "phone": "0700000000",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id, status FROM organisations WHERE contact_email=?",
            ("invitation-owner@example.com",)
        ).fetchone()
        assert organisation is not None
        assert organisation["status"] == "pending"

        owner = db.execute(
            """
            SELECT id, password_hash, is_active, organisation_id
            FROM users
            WHERE email=? AND organisation_id=?
            """,
            ("invitation-owner@example.com", organisation["id"])
        ).fetchone()
        assert owner is not None
        assert owner["is_active"] == 0
        owner_id = owner["id"]
        organisation_id = organisation["id"]

    admin_client = authenticated_client(app, admin_id)
    approval = admin_client.post(
        f"/platform/organisations/{organisation_id}/approve"
    )

    assert approval.status_code == 200
    assert b"Private owner invitation link" in approval.data

    match = re.search(
        rb"https://hub\.example\.test/setup-owner#([A-Za-z0-9_-]+)",
        approval.data
    )
    assert match is not None
    token = match.group(1).decode("ascii")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    with app.app_context():
        db = get_db()

        organisation = db.execute(
            "SELECT status FROM organisations WHERE id=?",
            (organisation_id,)
        ).fetchone()
        assert organisation["status"] == "active"

        owner = db.execute(
            """
            SELECT is_active, password_hash
            FROM users WHERE id=? AND organisation_id=?
            """,
            (owner_id, organisation_id)
        ).fetchone()
        assert owner["is_active"] == 0

        invitation = db.execute(
            """
            SELECT id, token_hash, created_at, expires_at,
                   used_at, revoked_at
            FROM organisation_owner_invitations
            WHERE organisation_id=? AND user_id=?
            """,
            (organisation_id, owner_id)
        ).fetchone()

        assert invitation is not None
        assert invitation["token_hash"] == token_hash
        assert token not in invitation["token_hash"]
        assert invitation["expires_at"] > invitation["created_at"]
        assert invitation["used_at"] is None
        assert invitation["revoked_at"] is None

        approval_audit = db.execute(
            """
            SELECT action, details
            FROM platform_audit_logs
            WHERE target_type='organisation'
              AND target_id=?
              AND action='organisation_approve'
            """,
            (str(organisation_id),)
        ).fetchone()
        invitation_audit = db.execute(
            """
            SELECT action, details
            FROM platform_audit_logs
            WHERE action='owner_invitation_created'
              AND target_id=?
            """,
            (str(owner_id),)
        ).fetchone()

        assert approval_audit is not None
        assert invitation_audit is not None
        assert token not in approval_audit["details"]
        assert token not in invitation_audit["details"]

    setup_page = client.get("/setup-owner")
    assert setup_page.status_code == 200
    assert setup_page.headers.get("Cache-Control") == "no-store"
    assert setup_page.headers.get("Referrer-Policy") == "no-referrer"

    password = "New-Owner-Password-2026!"
    # An unrelated invalid token creates both an account/IP and shared IP bucket.
    failed_attempt = client.post("/setup-owner", data={
        "token": "unrelated-invalid-token-for-bucket-test",
        "password": password,
        "confirm_password": password,
    })
    assert failed_attempt.status_code == 400

    with app.app_context():
        db = get_db()
        assert db.execute(
            "SELECT COUNT(*) FROM owner_invitation_throttles"
        ).fetchone()[0] == 2

    setup = client.post("/setup-owner", data={
        "token": token,
        "password": password,
        "confirm_password": password,
    })

    assert setup.status_code == 302
    assert "/login" in setup.headers["Location"]

    with app.app_context():
        db = get_db()

        # Successful redemption must not clear the shared IP-wide bucket.
        # The unrelated token bucket must also remain untouched.
        assert db.execute(
            "SELECT COUNT(*) FROM owner_invitation_throttles"
        ).fetchone()[0] == 2

        owner = db.execute(
            """
            SELECT password_hash, is_active, must_change_password
            FROM users WHERE id=? AND organisation_id=?
            """,
            (owner_id, organisation_id)
        ).fetchone()

        assert owner["is_active"] == 1
        assert owner["must_change_password"] == 0
        assert check_password_hash(owner["password_hash"], password)

        invitation = db.execute(
            """
            SELECT used_at, revoked_at
            FROM organisation_owner_invitations
            WHERE organisation_id=? AND user_id=?
            """,
            (organisation_id, owner_id)
        ).fetchone()
        assert invitation["used_at"] is not None
        assert invitation["revoked_at"] is None

        password_audit = db.execute(
            """
            SELECT action, actor_admin_id, details
            FROM platform_audit_logs
            WHERE action='organisation_owner_password_set'
              AND target_id=?
            """,
            (str(owner_id),)
        ).fetchone()
        assert password_audit is not None
        assert password_audit["actor_admin_id"] is None
        assert token not in password_audit["details"]

    replay = client.post("/setup-owner", data={
        "token": token,
        "password": password,
        "confirm_password": password,
    })
    assert replay.status_code == 400
    assert b"invalid or is no longer available" in replay.data


def test_suspending_organisation_revokes_owner_invitation_and_reactivation_does_not_reissue(
    app, admin_id
):
    app.config["PUBLIC_BASE_URL"] = "https://hub.example.test"
    client = app.test_client()

    registration = client.post("/register", data={
        "organisation_name": "Suspension Test Academy",
        "contact_name": "Suspension Test Owner",
        "email": "suspension-owner@example.com",
        "phone": "0700000001",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id FROM organisations WHERE contact_email=?",
            ("suspension-owner@example.com",)
        ).fetchone()
        assert organisation is not None
        organisation_id = organisation["id"]

    admin_client = authenticated_client(app, admin_id)

    approval = admin_client.post(
        f"/platform/organisations/{organisation_id}/approve"
    )
    assert approval.status_code == 200

    match = re.search(
        rb"https://hub\.example\.test/setup-owner#([A-Za-z0-9_-]+)",
        approval.data
    )
    assert match is not None
    token = match.group(1).decode("ascii")

    suspension = admin_client.post(
        f"/platform/organisations/{organisation_id}/suspend"
    )
    assert suspension.status_code == 302

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT status FROM organisations WHERE id=?",
            (organisation_id,)
        ).fetchone()
        assert organisation["status"] == "suspended"

        invitation = db.execute(
            """
            SELECT revoked_at, used_at
            FROM organisation_owner_invitations
            WHERE organisation_id=?
            """,
            (organisation_id,)
        ).fetchone()
        assert invitation is not None
        assert invitation["revoked_at"] is not None
        assert invitation["used_at"] is None

    rejected_setup = client.post("/setup-owner", data={
        "token": token,
        "password": "New-Owner-Password-2026!",
        "confirm_password": "New-Owner-Password-2026!",
    })
    assert rejected_setup.status_code == 400
    assert b"invalid or is no longer available" in rejected_setup.data

    reactivation = admin_client.post(
        f"/platform/organisations/{organisation_id}/reactivate"
    )
    assert reactivation.status_code == 302

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT status FROM organisations WHERE id=?",
            (organisation_id,)
        ).fetchone()
        assert organisation["status"] == "active"

        invitations = db.execute(
            """
            SELECT id, revoked_at
            FROM organisation_owner_invitations
            WHERE organisation_id=?
            """,
            (organisation_id,)
        ).fetchall()

        # Reactivation must not silently create a replacement invitation.
        assert len(invitations) == 1
        assert invitations[0]["revoked_at"] is not None

        owner = db.execute(
            """
            SELECT is_active
            FROM users
            WHERE email=? AND organisation_id=?
            """,
            ("suspension-owner@example.com", organisation_id)
        ).fetchone()
        assert owner["is_active"] == 0


def test_organisation_approval_is_blocked_without_trusted_public_url(
    app, admin_id
):
    app.config["PUBLIC_BASE_URL"] = ""
    client = app.test_client()

    registration = client.post("/register", data={
        "organisation_name": "Invalid URL Test Academy",
        "contact_name": "Invalid URL Owner",
        "email": "invalid-url-owner@example.com",
        "phone": "0700000002",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id, status FROM organisations WHERE contact_email=?",
            ("invalid-url-owner@example.com",)
        ).fetchone()
        assert organisation is not None
        organisation_id = organisation["id"]
        assert organisation["status"] == "pending"

    admin_client = authenticated_client(app, admin_id)
    response = admin_client.post(
        f"/platform/organisations/{organisation_id}/approve"
    )

    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT status FROM organisations WHERE id=?",
            (organisation_id,)
        ).fetchone()
        assert organisation["status"] == "pending"

        invitations = db.execute(
            """
            SELECT id FROM organisation_owner_invitations
            WHERE organisation_id=?
            """,
            (organisation_id,)
        ).fetchall()
        assert invitations == []

        approval_audit = db.execute(
            """
            SELECT id FROM platform_audit_logs
            WHERE action='organisation_approve'
              AND target_id=?
            """,
            (str(organisation_id),)
        ).fetchall()
        assert approval_audit == []


def test_expired_owner_invitation_cannot_activate_owner(app, admin_id):
    app.config["PUBLIC_BASE_URL"] = "https://hub.example.test"
    client = app.test_client()

    registration = client.post("/register", data={
        "organisation_name": "Expired Invitation Academy",
        "contact_name": "Expired Invitation Owner",
        "email": "expired-owner@example.com",
        "phone": "0700000003",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id FROM organisations WHERE contact_email=?",
            ("expired-owner@example.com",)
        ).fetchone()
        assert organisation is not None
        organisation_id = organisation["id"]

    admin_client = authenticated_client(app, admin_id)
    approval = admin_client.post(
        f"/platform/organisations/{organisation_id}/approve"
    )
    assert approval.status_code == 200

    match = re.search(
        rb"https://hub\.example\.test/setup-owner#([A-Za-z0-9_-]+)",
        approval.data
    )
    assert match is not None
    token = match.group(1).decode("ascii")

    with app.app_context():
        db = get_db()
        db.execute(
            """
            UPDATE organisation_owner_invitations
            SET expires_at = ?
            WHERE organisation_id = ?
            """,
            ("2000-01-01T00:00:00Z", organisation_id)
        )
        db.commit()

    response = client.post("/setup-owner", data={
        "token": token,
        "password": "Expired-Owner-Password-2026!",
        "confirm_password": "Expired-Owner-Password-2026!",
    })

    assert response.status_code == 400
    assert b"invalid or is no longer available" in response.data

    with app.app_context():
        db = get_db()
        owner = db.execute(
            """
            SELECT is_active
            FROM users
            WHERE email=? AND organisation_id=?
            """,
            ("expired-owner@example.com", organisation_id)
        ).fetchone()
        assert owner["is_active"] == 0

        invitation = db.execute(
            """
            SELECT used_at, revoked_at, expires_at
            FROM organisation_owner_invitations
            WHERE organisation_id=?
            """,
            (organisation_id,)
        ).fetchone()
        assert invitation["used_at"] is None
        assert invitation["revoked_at"] is None
        assert invitation["expires_at"] == "2000-01-01T00:00:00Z"


def test_owner_invitation_repeated_invalid_attempts_are_rate_limited(app):
    client = app.test_client()

    for attempt in range(5):
        response = client.post("/setup-owner", data={
            "token": "same-invalid-throttle-token",
            "password": "Any-Password-2026!",
            "confirm_password": "Any-Password-2026!",
        })
        assert response.status_code == 400

    blocked = client.post("/setup-owner", data={
        "token": "same-invalid-throttle-token",
        "password": "Any-Password-2026!",
        "confirm_password": "Any-Password-2026!",
    })

    assert blocked.status_code == 429
    assert b"invalid or is no longer available" in blocked.data


def test_organisation_detail_requires_platform_authentication_and_valid_id(
    app, admin_id
):
    client = app.test_client()

    response = client.get("/platform/organisations/1")
    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]

    admin_client = authenticated_client(app, admin_id)
    missing = admin_client.get("/platform/organisations/999999")
    assert missing.status_code == 404


def test_organisation_detail_shows_original_applicant_as_proposed_owner(
    app, admin_id
):
    registration = app.test_client().post("/register", data={
        "organisation_name": "Detail Page Academy",
        "contact_name": "Original Applicant",
        "email": "original-applicant@example.com",
        "phone": "0700123456",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id FROM organisations WHERE contact_email=?",
            ("original-applicant@example.com",)
        ).fetchone()
        assert organisation is not None
        organisation_id = organisation["id"]

        linked_owner = db.execute("""
            SELECT u.id, u.full_name, u.email, u.is_active
            FROM organisation_owners own
            JOIN users u
              ON u.id = own.user_id
             AND u.organisation_id = own.organisation_id
            WHERE own.organisation_id = ?
        """, (organisation_id,)).fetchone()
        assert linked_owner is not None
        assert linked_owner["email"] == "original-applicant@example.com"
        assert linked_owner["is_active"] == 0

    client = authenticated_client(app, admin_id)
    response = client.get(
        f"/platform/organisations/{organisation_id}"
    )

    assert response.status_code == 200
    assert b"Detail Page Academy" in response.data
    assert b"Original Applicant" in response.data
    assert b"original-applicant@example.com" in response.data
    assert b"Awaiting activation" in response.data
    assert b"Proposed owner / first administrator" in response.data
    assert b"No invitation recorded" in response.data


def test_organisation_detail_shows_invitation_without_exposing_secret(
    app, admin_id
):
    app.config["PUBLIC_BASE_URL"] = "https://hub.example.test"
    registration = app.test_client().post("/register", data={
        "organisation_name": "Approved Detail Academy",
        "contact_name": "Approved Detail Owner",
        "email": "approved-detail-owner@example.com",
        "phone": "0700654321",
    })
    assert registration.status_code == 200

    with app.app_context():
        db = get_db()
        organisation = db.execute(
            "SELECT id FROM organisations WHERE contact_email=?",
            ("approved-detail-owner@example.com",)
        ).fetchone()
        organisation_id = organisation["id"]

    client = authenticated_client(app, admin_id)
    approval = client.post(
        f"/platform/organisations/{organisation_id}/approve"
    )
    assert approval.status_code == 200

    with app.app_context():
        invitation = get_db().execute("""
            SELECT token_hash
            FROM organisation_owner_invitations
            WHERE organisation_id=?
            ORDER BY id DESC LIMIT 1
        """, (organisation_id,)).fetchone()
        assert invitation is not None
        secret_hash = invitation["token_hash"]

    response = client.get(
        f"/platform/organisations/{organisation_id}"
    )

    assert response.status_code == 200
    assert b"Approved Detail Owner" in response.data
    assert b"Invitation pending" in response.data
    assert b"Proposed owner / first administrator" in response.data
    assert secret_hash.encode("ascii") not in response.data
    assert b"token_hash" not in response.data


def _create_pending_subscription_payment(app, reference):
    with app.app_context():
        db = get_db()
        plan = db.execute("""
            SELECT id FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()
        assert plan is not None

        suffix = reference.replace("-", "")
        db.execute("""
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
        """, (
            f"Action Test School {suffix}",
            f"ACT-{suffix}",
            "Action Test Owner",
            f"{suffix.lower()}@example.com",
            now(),
        ))
        organisation_id = db.execute("""
            SELECT id FROM organisations WHERE code = ?
        """, (f"ACT-{suffix}",)).fetchone()["id"]

        db.execute("""
            INSERT INTO subscriptions (
                organisation_id, plan_id, status, created_at, updated_at,
                plan_name_snapshot, amount_snapshot, currency_snapshot,
                billing_interval_snapshot, discount_amount_snapshot,
                final_amount_snapshot
            )
            VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            organisation_id, plan["id"], now(), now(),
            "Agreed Historic Plan", 175000, "UGX", "annual", 0, 175000,
        ))
        subscription_id = db.execute("""
            SELECT id FROM subscriptions
            WHERE organisation_id = ?
        """, (organisation_id,)).fetchone()["id"]

        db.execute("""
            INSERT INTO subscription_payments (
                organisation_id, subscription_id, amount, currency,
                payment_method, provider, reference, status, submitted_at
            )
            VALUES (?, ?, ?, 'UGX', 'manual', 'Bank transfer',
                    ?, 'pending', ?)
        """, (organisation_id, subscription_id, 175000, reference, now()))

        payment_id = db.execute("""
            SELECT id FROM subscription_payments WHERE reference = ?
        """, (reference,)).fetchone()["id"]
        db.commit()
        return organisation_id, subscription_id, payment_id


def test_platform_verifies_payment_and_activates_saved_annual_term(
    app, admin_id
):
    organisation_id, subscription_id, payment_id = (
        _create_pending_subscription_payment(app, "ACTION-VERIFY-001")
    )

    with app.app_context():
        db = get_db()
        db.execute("""
            UPDATE platform_settings
            SET setting_value = '11'
            WHERE setting_key = 'grace_period_days'
        """)
        db.execute("""
            INSERT INTO payments (amount, currency, reference, status)
            VALUES (50000, 'UGX', 'VERIFY-STUDENT-PAYMENT-001', 'Pending')
        """)
        db.commit()

    client = authenticated_client(app, admin_id)
    response = client.post(f"/platform/payments/{payment_id}/verify")
    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        payment = db.execute("""
            SELECT status, verified_by, verified_at
            FROM subscription_payments WHERE id = ?
        """, (payment_id,)).fetchone()
        subscription = db.execute("""
            SELECT status, starts_at, ends_at, grace_ends_at,
                   plan_name_snapshot, amount_snapshot,
                   billing_interval_snapshot, final_amount_snapshot
            FROM subscriptions
            WHERE id = ? AND organisation_id = ?
        """, (subscription_id, organisation_id)).fetchone()

        assert payment["status"] == "verified"
        assert payment["verified_by"] == admin_id
        assert payment["verified_at"]

        assert subscription["status"] == "active"
        assert subscription["plan_name_snapshot"] == "Agreed Historic Plan"
        assert subscription["amount_snapshot"] == 175000
        assert subscription["billing_interval_snapshot"] == "annual"
        assert subscription["final_amount_snapshot"] == 175000

        from datetime import datetime, timedelta, timezone
        import calendar

        start = datetime.fromisoformat(
            subscription["starts_at"].replace("Z", "+00:00")
        )
        end = datetime.fromisoformat(
            subscription["ends_at"].replace("Z", "+00:00")
        )
        grace_end = datetime.fromisoformat(
            subscription["grace_ends_at"].replace("Z", "+00:00")
        )

        month_index = start.month - 1 + 12
        target_year = start.year + month_index // 12
        target_month = month_index % 12 + 1
        target_day = min(
            start.day, calendar.monthrange(target_year, target_month)[1]
        )
        expected_end = start.replace(
            year=target_year, month=target_month, day=target_day
        )

        assert start.tzinfo == timezone.utc
        assert end == expected_end
        assert grace_end == end + timedelta(days=11)

        student_payment = db.execute("""
            SELECT status, verified_by, verified_at
            FROM payments
            WHERE reference = 'VERIFY-STUDENT-PAYMENT-001'
        """).fetchone()
        assert student_payment["status"] == "Pending"
        assert student_payment["verified_by"] is None
        assert student_payment["verified_at"] is None

        audit = db.execute("""
            SELECT action, target_id, details
            FROM platform_audit_logs
            WHERE target_type = 'subscription_payment'
              AND target_id = ?
        """, (str(payment_id),)).fetchone()
        assert audit is not None
        assert audit["action"] == "subscription_payment_verified"
        assert "annual" in audit["details"]
        assert "11" in audit["details"]


def test_platform_rejects_payment_and_cancels_pending_subscription(
    app, admin_id
):
    organisation_id, subscription_id, payment_id = (
        _create_pending_subscription_payment(app, "ACTION-REJECT-001")
    )

    client = authenticated_client(app, admin_id)
    response = client.post(f"/platform/payments/{payment_id}/reject")
    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        payment = db.execute("""
            SELECT status, verified_by, verified_at
            FROM subscription_payments WHERE id = ?
        """, (payment_id,)).fetchone()
        subscription = db.execute("""
            SELECT status FROM subscriptions
            WHERE id = ? AND organisation_id = ?
        """, (subscription_id, organisation_id)).fetchone()

        assert payment["status"] == "rejected"
        assert payment["verified_by"] is None
        assert payment["verified_at"] is None
        assert subscription["status"] == "cancelled"

        audit = db.execute("""
            SELECT action, target_id
            FROM platform_audit_logs
            WHERE target_type = 'subscription_payment'
              AND target_id = ?
        """, (str(payment_id),)).fetchone()
        assert audit is not None
        assert audit["action"] == "subscription_payment_rejected"


def test_payment_register_requires_platform_authentication(app):
    response = app.test_client().get("/platform/payments")

    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]


def test_payment_register_displays_actions_and_separates_student_payments(
    app, admin_id
):
    with app.app_context():
        db = get_db()

        plan = db.execute("""
            SELECT id FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()

        assert plan is not None, "Expected seeded Professional plan."

        db.execute("""
            INSERT INTO organisations
                (name, code, status, contact_name, contact_email, created_at)
            VALUES (?, ?, 'active', ?, ?, ?)
        """, (
            "Payment Register Test School",
            "PAY-TEST-001",
            "Test Owner",
            "payment-owner@example.com",
            now(),
        ))

        organisation_id = db.execute("""
            SELECT id FROM organisations WHERE code = ?
        """, ("PAY-TEST-001",)).fetchone()["id"]

        db.execute("""
            INSERT INTO subscriptions (
                organisation_id, plan_id, status,
                starts_at, ends_at, grace_ends_at,
                created_at, updated_at,
                plan_name_snapshot, amount_snapshot,
                currency_snapshot, billing_interval_snapshot,
                discount_amount_snapshot, final_amount_snapshot
            )
            VALUES (?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            organisation_id,
            plan["id"],
            now(),
            "2027-03-09",
            "2027-03-16",
            now(),
            now(),
            "Historic Professional Plan",
            250000,
            "UGX",
            "quarterly",
            25000,
            225000,
        ))

        subscription_id = db.execute("""
            SELECT id FROM subscriptions
            WHERE organisation_id = ?
        """, (organisation_id,)).fetchone()["id"]

        db.execute("""
            INSERT INTO subscription_payments (
                organisation_id, subscription_id, amount, currency,
                payment_method, provider, reference,
                provider_transaction_id, status, submitted_at
            )
            VALUES (?, ?, ?, 'UGX', 'manual', 'Bank transfer',
                    'SUB-PAY-REF-001', 'TXN-SUB-001', 'pending', ?)
        """, (
            organisation_id,
            subscription_id,
            225000,
            now(),
        ))

        # A tenant student payment must remain separate from the
        # organisation subscription payment register.
        db.execute("""
            INSERT INTO payments (amount, currency, reference, status)
            VALUES (?, 'UGX', ?, 'Pending')
        """, (50000, "TENANT-STUDENT-REF-001"))

        db.commit()

        before_subscriptions = [
            tuple(item)
            for item in db.execute("""
                SELECT id, organisation_id, status,
                       amount_snapshot, final_amount_snapshot
                FROM subscriptions ORDER BY id
            """).fetchall()
        ]

        before_subscription_payments = [
            tuple(item)
            for item in db.execute("""
                SELECT id, organisation_id, subscription_id,
                       amount, reference, status, verified_by, verified_at
                FROM subscription_payments ORDER BY id
            """).fetchall()
        ]

        before_student_payments = [
            tuple(item)
            for item in db.execute("""
                SELECT id, student_id, amount, reference,
                       status, verified_by, verified_at
                FROM payments ORDER BY id
            """).fetchall()
        ]

    client = authenticated_client(app, admin_id)

    response = client.get(
        "/platform/payments?status=pending&q=SUB-PAY-REF-001"
    )

    assert response.status_code == 200
    assert b"Payments & Reconciliation" in response.data
    assert b"Subscription payment register" in response.data
    assert b"Payment Register Test School" in response.data
    assert b"Historic Professional Plan" in response.data
    assert b"SUB-PAY-REF-001" in response.data
    assert b"TXN-SUB-001" in response.data
    assert b"Bank transfer" in response.data
    assert b"225,000.00" in response.data
    assert b"Pending" in response.data
    assert b"TENANT-STUDENT-REF-001" not in response.data
    assert b"Verify" in response.data
    assert b"Reject" in response.data

    # A different status filter must not return the pending payment.
    filtered_response = client.get(
        "/platform/payments?status=verified&q=SUB-PAY-REF-001"
    )
    assert filtered_response.status_code == 200
    assert b"No subscription payments match these filters." in (
        filtered_response.data
    )
    # The empty-state message confirms no verified payment matched.
    with app.app_context():
        db = get_db()

        after_subscriptions = [
            tuple(item)
            for item in db.execute("""
                SELECT id, organisation_id, status,
                       amount_snapshot, final_amount_snapshot
                FROM subscriptions ORDER BY id
            """).fetchall()
        ]

        after_subscription_payments = [
            tuple(item)
            for item in db.execute("""
                SELECT id, organisation_id, subscription_id,
                       amount, reference, status, verified_by, verified_at
                FROM subscription_payments ORDER BY id
            """).fetchall()
        ]

        after_student_payments = [
            tuple(item)
            for item in db.execute("""
                SELECT id, student_id, amount, reference,
                       status, verified_by, verified_at
                FROM payments ORDER BY id
            """).fetchall()
        ]

    assert after_subscriptions == before_subscriptions
    assert after_subscription_payments == before_subscription_payments
    assert after_student_payments == before_student_payments


def test_subscription_plan_edit_requires_platform_authentication(app):
    with app.app_context():
        plan = get_db().execute(
            "SELECT id FROM subscription_plans LIMIT 1"
        ).fetchone()
        assert plan is not None

    response = app.test_client().post(
        f"/platform/subscription-plans/{plan['id']}/edit",
        data={"name": "Unauthorised change"},
    )

    assert response.status_code == 302
    assert "/platform/login" in response.headers["Location"]


def test_subscription_plan_edit_updates_plan_and_writes_audit(
    app, admin_id
):
    with app.app_context():
        db = get_db()
        plan = db.execute("""
            SELECT id, name FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()
        assert plan is not None
        plan_id = plan["id"]
        original_name = plan["name"]

    client = authenticated_client(app, admin_id)
    response = client.post(
        f"/platform/subscription-plans/{plan_id}/edit",
        data={
            "name": "Professional Quarterly Updated",
            "description": "Updated plan description",
            "amount": "275000.00",
            "currency": "UGX",
            "billing_interval": "quarterly",
            "max_students": "300",
            "max_staff": "20",
            "storage_limit_mb": "2048",
            # Unchecked means inactive.
        },
    )

    assert response.status_code == 302
    assert "/platform/subscriptions" in response.headers["Location"]

    with app.app_context():
        db = get_db()
        updated = db.execute("""
            SELECT name, description, amount, currency,
                   billing_interval, max_students, max_staff,
                   storage_limit_mb, is_active
            FROM subscription_plans WHERE id = ?
        """, (plan_id,)).fetchone()

        assert updated["name"] == "Professional Quarterly Updated"
        assert updated["description"] == "Updated plan description"
        assert float(updated["amount"]) == 275000.00
        assert updated["currency"] == "UGX"
        assert updated["billing_interval"] == "quarterly"
        assert updated["max_students"] == 300
        assert updated["max_staff"] == 20
        assert updated["storage_limit_mb"] == 2048
        assert updated["is_active"] == 0

        audit_entry = db.execute("""
            SELECT actor_admin_id, action, target_type, target_id, details
            FROM platform_audit_logs
            WHERE action = 'subscription_plan_updated'
              AND target_id = ?
            ORDER BY id DESC LIMIT 1
        """, (str(plan_id),)).fetchone()

        assert audit_entry is not None
        assert audit_entry["actor_admin_id"] == admin_id
        assert audit_entry["target_type"] == "subscription_plan"

        import json
        details = json.loads(audit_entry["details"])
        assert details["before"]["name"] == original_name
        assert details["after"]["name"] == "Professional Quarterly Updated"
        assert details["after"]["amount"] == "275000.00"


def test_subscription_plan_edit_rejects_invalid_price_without_changes(
    app, admin_id
):
    with app.app_context():
        db = get_db()
        plan = db.execute("""
            SELECT id, name, amount, is_active
            FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()
        assert plan is not None
        plan_id = plan["id"]
        before = tuple(plan)

    client = authenticated_client(app, admin_id)
    response = client.post(
        f"/platform/subscription-plans/{plan_id}/edit",
        data={
            "name": "Should Not Be Saved",
            "description": "Invalid price test",
            "amount": "not-a-price",
            "currency": "UGX",
            "billing_interval": "quarterly",
        },
    )

    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        after = db.execute("""
            SELECT id, name, amount, is_active
            FROM subscription_plans WHERE id = ?
        """, (plan_id,)).fetchone()
        assert tuple(after) == before

        audit_count = db.execute("""
            SELECT COUNT(*) AS total
            FROM platform_audit_logs
            WHERE action = 'subscription_plan_updated'
              AND target_id = ?
        """, (str(plan_id),)).fetchone()["total"]
        assert audit_count == 0



def test_subscription_plan_edit_rejects_zero_price_without_changes(
    app, admin_id
):
    with app.app_context():
        db = get_db()
        plan = db.execute("""
            SELECT id, name, amount, is_active
            FROM subscription_plans
            WHERE name = ?
        """, ("Professional (Quarterly)",)).fetchone()
        assert plan is not None
        plan_id = plan["id"]
        before = tuple(plan)

    client = authenticated_client(app, admin_id)
    response = client.post(
        f"/platform/subscription-plans/{plan_id}/edit",
        data={
            "name": "Should Not Be Saved",
            "description": "Zero price test",
            "amount": "0",
            "currency": "UGX",
            "billing_interval": "quarterly",
        },
    )

    assert response.status_code == 302

    with app.app_context():
        db = get_db()
        after = db.execute("""
            SELECT id, name, amount, is_active
            FROM subscription_plans WHERE id = ?
        """, (plan_id,)).fetchone()
        assert tuple(after) == before

        audit_count = db.execute("""
            SELECT COUNT(*) AS total
            FROM platform_audit_logs
            WHERE action = 'subscription_plan_updated'
              AND target_id = ?
        """, (str(plan_id),)).fetchone()["total"]
        assert audit_count == 0


def test_subscription_plan_edit_rejects_duplicate_name(
    app, admin_id
):
    with app.app_context():
        db = get_db()
        plans = db.execute("""
            SELECT id, name FROM subscription_plans ORDER BY id LIMIT 2
        """).fetchall()
        assert len(plans) == 2
        plan_id = plans[0]["id"]
        duplicate_name = plans[1]["name"]
        original_name = plans[0]["name"]

    client = authenticated_client(app, admin_id)
    response = client.post(
        f"/platform/subscription-plans/{plan_id}/edit",
        data={
            "name": duplicate_name,
            "description": "",
            "amount": "100000",
            "currency": "UGX",
            "billing_interval": "quarterly",
        },
    )

    assert response.status_code == 302

    with app.app_context():
        updated = get_db().execute(
            "SELECT name FROM subscription_plans WHERE id = ?",
            (plan_id,)
        ).fetchone()
        assert updated["name"] == original_name

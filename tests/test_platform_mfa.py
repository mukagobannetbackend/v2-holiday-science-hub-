import pyotp
import pytest

from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from app import create_app
from flask import session

from app.auth import (
    complete_platform_login,
    current_platform_admin,
    platform_login,
    platform_logout,
    set_platform_admin_password,
)
from app.db import get_db, now
from app.platform_mfa import (
    activate_mfa,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    start_mfa_setup,
    verify_platform_recovery_code,
    verify_platform_totp,
)


TEST_MFA_KEY = Fernet.generate_key().decode()


@pytest.fixture()
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "mfa-test.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
        "WTF_CSRF_ENABLED": False,
    })


@pytest.fixture()
def admin_id(app):
    with app.app_context():
        db = get_db()
        db.execute(
            """
            INSERT INTO platform_admins
                (full_name, email, password_hash, is_active,
                 must_change_password, created_at)
            VALUES (?, ?, ?, 1, 0, ?)
            """,
            (
                "MFA Test Admin",
                "mfa-test@example.com",
                generate_password_hash("Test-Password-12345"),
                now(),
            )
        )
        db.commit()

        return db.execute(
            "SELECT id FROM platform_admins WHERE email=?",
            ("mfa-test@example.com",)
        ).fetchone()["id"]


def test_mfa_secret_is_encrypted_and_can_be_decrypted(app):
    with app.app_context():
        secret = pyotp.random_base32()
        encrypted = encrypt_mfa_secret(secret)

        assert encrypted != secret
        assert decrypt_mfa_secret(encrypted) == secret


def test_mfa_setup_stores_encrypted_pending_secret_and_creates_qr(
    app, admin_id
):
    with app.app_context():
        setup = start_mfa_setup(admin_id)

        admin = get_db().execute(
            """
            SELECT mfa_enabled, mfa_secret_encrypted,
                   mfa_pending_secret_encrypted
            FROM platform_admins WHERE id=?
            """,
            (admin_id,)
        ).fetchone()

        assert admin["mfa_enabled"] == 0
        assert admin["mfa_secret_encrypted"] is None
        assert admin["mfa_pending_secret_encrypted"] != setup["secret"]
        assert decrypt_mfa_secret(
            admin["mfa_pending_secret_encrypted"]
        ) == setup["secret"]
        assert setup["provisioning_uri"].startswith("otpauth://totp/")
        assert setup["qr_data_uri"].startswith("data:image/png;base64,")


def test_mfa_activation_rejects_invalid_code(app, admin_id):
    with app.app_context():
        start_mfa_setup(admin_id)

        assert activate_mfa(admin_id, "000000") is None

        admin = get_db().execute(
            "SELECT mfa_enabled FROM platform_admins WHERE id=?",
            (admin_id,)
        ).fetchone()

        assert admin["mfa_enabled"] == 0


def test_mfa_activation_generates_recovery_codes_and_stores_hashes(
    app, admin_id
):
    with app.app_context():
        setup = start_mfa_setup(admin_id)
        code = pyotp.TOTP(setup["secret"]).now()

        recovery_codes = activate_mfa(admin_id, code)

        assert recovery_codes is not None
        assert len(recovery_codes) == 10
        assert len(set(recovery_codes)) == 10

        admin = get_db().execute(
            """
            SELECT mfa_enabled, mfa_secret_encrypted,
                   mfa_pending_secret_encrypted, mfa_verified_at
            FROM platform_admins WHERE id=?
            """,
            (admin_id,)
        ).fetchone()

        assert admin["mfa_enabled"] == 1
        assert admin["mfa_secret_encrypted"] is not None
        assert admin["mfa_pending_secret_encrypted"] is None
        assert admin["mfa_verified_at"] is not None

        stored = get_db().execute(
            """
            SELECT code_hash FROM platform_mfa_recovery_codes
            WHERE admin_id=?
            """,
            (admin_id,)
        ).fetchall()

        assert len(stored) == 10
        assert all(
            code not in record["code_hash"]
            for code in recovery_codes
            for record in stored
        )


def test_totp_replay_is_rejected(app, admin_id):
    with app.app_context():
        setup = start_mfa_setup(admin_id)
        code = pyotp.TOTP(setup["secret"]).now()

        assert activate_mfa(admin_id, code)

        # The activation code has already consumed this time step.
        assert verify_platform_totp(admin_id, code) is False


def test_totp_accepts_a_new_time_step(app, admin_id, monkeypatch):
    import app.platform_mfa as mfa

    with app.app_context():
        setup = start_mfa_setup(admin_id)
        totp = pyotp.TOTP(setup["secret"])
        activation_code = totp.now()

        assert activate_mfa(admin_id, activation_code)

        next_step = int(mfa.time.time()) // totp.interval + 1
        monkeypatch.setattr(
            mfa.time,
            "time",
            lambda: next_step * totp.interval
        )

        next_code = totp.at(next_step * totp.interval)

        assert verify_platform_totp(admin_id, next_code) is True
        assert verify_platform_totp(admin_id, next_code) is False


def test_recovery_code_can_only_be_used_once(app, admin_id):
    with app.app_context():
        setup = start_mfa_setup(admin_id)
        code = pyotp.TOTP(setup["secret"]).now()
        recovery_codes = activate_mfa(admin_id, code)

        recovery_code = recovery_codes[0]

        assert verify_platform_recovery_code(
            admin_id, recovery_code
        ) is True

        assert verify_platform_recovery_code(
            admin_id, recovery_code
        ) is False

        assert verify_platform_recovery_code(
            admin_id, "INVALID"
        ) is False


def test_mfa_cannot_be_enabled_without_pending_setup(app, admin_id):
    with app.app_context():
        assert activate_mfa(admin_id, "123456") is None
        assert verify_platform_totp(admin_id, "123456") is False


def test_password_login_creates_pending_state_not_platform_session(
    app, admin_id
):
    with app.test_request_context("/platform/login"):
        admin = platform_login(
            "mfa-test@example.com",
            "Test-Password-12345"
        )

        assert admin is not None
        assert session["pending_platform_admin_id"] == admin_id
        assert "platform_admin_id" not in session
        assert "platform_session_token" not in session
        assert current_platform_admin() is None

        total = get_db().execute(
            "SELECT COUNT(*) AS total FROM platform_sessions WHERE admin_id=?",
            (admin_id,)
        ).fetchone()["total"]

        assert total == 0


def test_mfa_completion_issues_verified_platform_session(
    app, admin_id
):
    with app.app_context():
        setup = start_mfa_setup(admin_id)
        activation_code = pyotp.TOTP(setup["secret"]).now()
        assert activate_mfa(admin_id, activation_code)

    with app.test_request_context("/platform/login"):
        admin = platform_login(
            "mfa-test@example.com",
            "Test-Password-12345"
        )
        assert admin is not None

        # Password alone, even with MFA enabled, cannot create a session.
        assert complete_platform_login(admin_id) is None
        assert "platform_session_token" not in session

        # A fresh password login plus a recent MFA verification can proceed.
        admin = platform_login(
            "mfa-test@example.com",
            "Test-Password-12345"
        )
        assert admin is not None
        import time
        session["pending_platform_mfa_verified_at"] = int(time.time())

        completed = complete_platform_login(admin_id)

        assert completed is not None
        assert session.get("platform_admin_id") == admin_id
        assert session.get("platform_session_token")
        assert "pending_platform_admin_id" not in session

        import hashlib

        token_hash = hashlib.sha256(
            session["platform_session_token"].encode()
        ).hexdigest()

        db = get_db()
        db.execute(
            """
            UPDATE platform_sessions
            SET last_seen_at = ?
            WHERE admin_id = ? AND session_token_hash = ?
            """,
            ("2000-01-01T00:00:00Z", admin_id, token_hash)
        )
        db.commit()

        original_expiry = db.execute(
            """
            SELECT expires_at
            FROM platform_sessions
            WHERE admin_id = ? AND session_token_hash = ?
            """,
            (admin_id, token_hash)
        ).fetchone()["expires_at"]

        authenticated = current_platform_admin()
        assert authenticated is not None
        assert authenticated["mfa_enabled"] == 1

        stored = db.execute(
            """
            SELECT mfa_verified_at, last_seen_at, expires_at
            FROM platform_sessions
            WHERE admin_id = ? AND session_token_hash = ?
            """,
            (admin_id, token_hash)
        ).fetchone()

        assert stored["mfa_verified_at"] is not None
        assert stored["last_seen_at"] != "2000-01-01T00:00:00Z"
        assert stored["expires_at"] == original_expiry

        refreshed_last_seen = stored["last_seen_at"]

        # A second check within five minutes must not update activity again.
        assert current_platform_admin() is not None
        stored_again = db.execute(
            """
            SELECT last_seen_at, expires_at
            FROM platform_sessions
            WHERE admin_id = ? AND session_token_hash = ?
            """,
            (admin_id, token_hash)
        ).fetchone()

        assert stored_again["last_seen_at"] == refreshed_last_seen
        assert stored_again["expires_at"] == original_expiry


def test_failed_platform_login_preserves_tenant_session(app):
    with app.test_request_context("/platform/login"):
        session["user_id"] = 101
        session["organisation_id"] = 7
        session["role"] = "teacher"

        assert platform_login(
            "missing@example.com",
            "wrong-password"
        ) is None

        assert session["user_id"] == 101
        assert session["organisation_id"] == 7
        assert session["role"] == "teacher"


def test_successful_platform_password_step_preserves_tenant_session(
    app, admin_id
):
    with app.test_request_context("/platform/login"):
        session["user_id"] = 202
        session["organisation_id"] = 9
        session["role"] = "teacher"

        admin = platform_login(
            "mfa-test@example.com",
            "Test-Password-12345"
        )

        assert admin is not None
        assert session["pending_platform_admin_id"] == admin_id
        assert session["user_id"] == 202
        assert session["organisation_id"] == 9
        assert session["role"] == "teacher"


def test_platform_logout_preserves_tenant_session(app):
    with app.test_request_context("/platform/logout"):
        session["user_id"] = 303
        session["organisation_id"] = 11
        session["role"] = "teacher"
        session["platform_admin_id"] = 44
        session["platform_session_token"] = "test-platform-token"

        platform_logout()

        assert session["user_id"] == 303
        assert session["organisation_id"] == 11
        assert session["role"] == "teacher"
        assert "platform_admin_id" not in session
        assert "platform_session_token" not in session


def test_mfa_setup_reuses_pending_secret(app, admin_id):
    with app.app_context():
        first_setup = start_mfa_setup(admin_id)
        second_setup = start_mfa_setup(admin_id)

        assert first_setup["secret"] == second_setup["secret"]
        assert first_setup["provisioning_uri"] == second_setup["provisioning_uri"]


def test_platform_mfa_enrollment_and_subsequent_login_routes(
    app, admin_id
):
    client = app.test_client()

    # First sign-in: password leads to mandatory MFA setup.
    response = client.post(
        "/platform/login",
        data={
            "email": "mfa-test@example.com",
            "password": "Test-Password-12345",
        },
    )
    assert response.status_code == 302
    assert "/platform/mfa/setup" in response.headers["Location"]

    # The setup page renders the QR code and manual secret.
    response = client.get("/platform/mfa/setup")
    assert response.status_code == 200
    assert b"Google Authenticator" in response.data
    assert b"Activate MFA" in response.data
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["Expires"] == "0"

    with app.app_context():
        admin = get_db().execute(
            """
            SELECT mfa_pending_secret_encrypted
            FROM platform_admins WHERE id=?
            """,
            (admin_id,),
        ).fetchone()
        secret = decrypt_mfa_secret(
            admin["mfa_pending_secret_encrypted"]
        )

    # A valid authenticator code activates MFA and displays recovery codes.
    code = pyotp.TOTP(secret).now()
    response = client.post(
        "/platform/mfa/setup",
        data={"code": code},
    )
    assert response.status_code == 200
    assert b"Save your recovery codes" in response.data
    assert b"Print recovery codes" in response.data
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["Expires"] == "0"

    # Sign out, then confirm the next password sign-in requires MFA.
    response = client.post("/platform/logout")
    assert response.status_code == 302

    response = client.post(
        "/platform/login",
        data={
            "email": "mfa-test@example.com",
            "password": "Test-Password-12345",
        },
    )
    assert response.status_code == 302
    assert "/platform/mfa/verify" in response.headers["Location"]

    response = client.get("/platform/mfa/verify")
    assert response.status_code == 200
    assert b"Verify your identity" in response.data
    assert b"recovery code" in response.data
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["Expires"] == "0"


def test_platform_auth_account_ip_bucket_locks_after_five_failures(
    app, admin_id
):
    from app.auth import (
        platform_auth_is_locked,
        record_platform_auth_failure,
    )

    with app.app_context():
        with app.test_request_context(
            "/platform/login",
            environ_base={"REMOTE_ADDR": "203.0.113.10"},
        ):
            identity = "mfa-test@example.com"

            assert not platform_auth_is_locked("password", identity)

            for attempt in range(4):
                record_platform_auth_failure("password", identity)
                assert not platform_auth_is_locked("password", identity)

            record_platform_auth_failure("password", identity)
            assert platform_auth_is_locked("password", identity)


def test_platform_auth_ip_wide_bucket_has_separate_threshold(app):
    from app.auth import (
        platform_auth_is_locked,
        record_platform_auth_failure,
    )

    with app.app_context():
        with app.test_request_context(
            "/platform/login",
            environ_base={"REMOTE_ADDR": "203.0.113.20"},
        ):
            for attempt in range(19):
                record_platform_auth_failure(
                    "password",
                    f"admin-{attempt}@example.com",
                )

            assert not platform_auth_is_locked(
                "password", "another-admin@example.com"
            )

            record_platform_auth_failure(
                "password",
                "twentieth-admin@example.com",
            )

            assert platform_auth_is_locked(
                "password", "another-admin@example.com"
            )


def test_platform_auth_purposes_are_isolated_and_success_clears_failures(
    app, admin_id
):
    from app.auth import (
        clear_platform_auth_failures,
        platform_auth_is_locked,
        record_platform_auth_failure,
    )

    with app.app_context():
        with app.test_request_context(
            "/platform/login",
            environ_base={"REMOTE_ADDR": "203.0.113.30"},
        ):
            identity = "mfa-test@example.com"

            for _ in range(5):
                record_platform_auth_failure("password", identity)

            assert platform_auth_is_locked("password", identity)
            assert not platform_auth_is_locked("mfa", identity)

            clear_platform_auth_failures("password", identity)

            assert not platform_auth_is_locked("password", identity)

            remaining = get_db().execute(
                """
                SELECT COUNT(*) AS total
                FROM platform_auth_throttles
                WHERE purpose = 'password'
                """
            ).fetchone()["total"]

            assert remaining == 0


def test_platform_password_route_enforces_lockout(app, admin_id):
    client = app.test_client()

    for _ in range(5):
        response = client.post(
            "/platform/login",
            data={
                "email": "mfa-test@example.com",
                "password": "Wrong-Password-12345",
            },
        )
        assert response.status_code == 200

    # Even the correct password must be rejected while the account/IP
    # throttle bucket remains locked.
    response = client.post(
        "/platform/login",
        data={
            "email": "mfa-test@example.com",
            "password": "Test-Password-12345",
        },
    )
    assert response.status_code == 200

    with client.session_transaction() as browser_session:
        assert "pending_platform_admin_id" not in browser_session
        assert "platform_session_token" not in browser_session


def test_platform_mfa_verify_route_enforces_lockout(app, admin_id):
    import time

    with app.app_context():
        setup = start_mfa_setup(admin_id)
        activation_code = pyotp.TOTP(setup["secret"]).now()
        recovery_codes = activate_mfa(admin_id, activation_code)
        assert recovery_codes

    client = app.test_client()

    with client.session_transaction() as browser_session:
        browser_session["pending_platform_admin_id"] = admin_id
        browser_session["pending_platform_login_at"] = int(time.time())

    for _ in range(5):
        response = client.post(
            "/platform/mfa/verify",
            data={"code": "INVALID-CODE"},
        )
        assert response.status_code == 302

    # A valid recovery code must not bypass an active MFA lockout.
    response = client.post(
        "/platform/mfa/verify",
        data={"code": recovery_codes[0]},
    )
    assert response.status_code == 302

    with app.app_context():
        recovery_record = get_db().execute(
            """
            SELECT used_at
            FROM platform_mfa_recovery_codes
            WHERE admin_id = ?
            """,
            (admin_id,),
        ).fetchall()

        assert recovery_record
        assert all(record["used_at"] is None for record in recovery_record)


def test_platform_mfa_enrollment_route_enforces_lockout(app, admin_id):
    import time

    with app.app_context():
        setup = start_mfa_setup(admin_id)
        totp = pyotp.TOTP(setup["secret"])
        valid_code = totp.now()
        invalid_code = "000000" if valid_code != "000000" else "000001"

    client = app.test_client()

    with client.session_transaction() as browser_session:
        browser_session["pending_platform_admin_id"] = admin_id
        browser_session["pending_platform_login_at"] = int(time.time())

    for _ in range(5):
        response = client.post(
            "/platform/mfa/setup",
            data={"code": invalid_code},
        )
        assert response.status_code == 302

    # A valid enrollment code must not activate MFA during lockout.
    response = client.post(
        "/platform/mfa/setup",
        data={"code": valid_code},
    )
    assert response.status_code == 302

    with app.app_context():
        admin = get_db().execute(
            """
            SELECT mfa_enabled, mfa_pending_secret_encrypted
            FROM platform_admins
            WHERE id = ?
            """,
            (admin_id,),
        ).fetchone()

        assert admin["mfa_enabled"] == 0
        assert admin["mfa_pending_secret_encrypted"] is not None


@pytest.mark.parametrize(
    ("forwarded_ip", "expected_ip"),
    [
        ("198.51.100.42", "198.51.100.42"),
        ("2001:db8::42", "2001:db8::42"),
    ],
)
def test_platform_client_ip_accepts_valid_cloudflare_addresses(
    app, forwarded_ip, expected_ip
):
    from app.auth import _platform_client_ip

    app.config["APP_ENV"] = "production"
    with app.test_request_context(
        "/",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={"CF-Connecting-IP": forwarded_ip},
    ):
        assert _platform_client_ip() == expected_ip


@pytest.mark.parametrize(
    "forwarded_ip", [None, "not-an-ip", "198.51.100.999"]
)
def test_platform_client_ip_falls_back_for_missing_or_invalid_header(
    app, forwarded_ip
):
    from app.auth import _platform_client_ip

    app.config["APP_ENV"] = "production"
    headers = {}
    if forwarded_ip is not None:
        headers["CF-Connecting-IP"] = forwarded_ip

    with app.test_request_context(
        "/",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers=headers,
    ):
        assert _platform_client_ip() == "10.0.0.5"


def test_platform_client_ip_ignores_forged_x_forwarded_for(app):
    from app.auth import _platform_client_ip

    app.config["APP_ENV"] = "production"
    with app.test_request_context(
        "/",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    ):
        assert _platform_client_ip() == "10.0.0.5"


def test_platform_client_ip_uses_remote_addr_outside_production(app):
    from app.auth import _platform_client_ip

    app.config["APP_ENV"] = "development"
    with app.test_request_context(
        "/",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={"CF-Connecting-IP": "203.0.113.99"},
    ):
        assert _platform_client_ip() == "10.0.0.5"


@pytest.mark.parametrize(
    "secret_key",
    [
        None,
        "too-short",
        "dev-only-change-me",
    ],
)
def test_production_rejects_weak_secret_even_when_testing(secret_key, tmp_path):
    config = {
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": secret_key,
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "weak-secret.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    }

    with pytest.raises(RuntimeError, match="FLASK_SECRET_KEY"):
        create_app(config)


@pytest.mark.parametrize("mfa_key", [None, "invalid-fernet-key"])
def test_production_rejects_invalid_mfa_key_even_when_testing(
    mfa_key, tmp_path
):
    config = {
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": "a-production-secret-key-with-more-than-32-bytes",
        "MFA_ENCRYPTION_KEY": mfa_key,
        "DATABASE_PATH": str(tmp_path / "invalid-mfa-key.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    }

    with pytest.raises(RuntimeError, match="MFA_ENCRYPTION_KEY"):
        create_app(config)


def test_production_accepts_valid_secrets_even_when_testing(tmp_path):
    app = create_app({
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": "a-production-secret-key-with-more-than-32-bytes",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "valid-production.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    })

    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["DEBUG"] is False
    assert app.config["PREFERRED_URL_SCHEME"] == "https"


def test_security_headers_are_present_in_development(app):
    response = app.test_client().get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert (
        response.headers["Referrer-Policy"]
        == "strict-origin-when-cross-origin"
    )
    assert "Strict-Transport-Security" not in response.headers
    assert "Cache-Control" not in response.headers
    assert "Pragma" not in response.headers
    assert "Expires" not in response.headers


def test_security_headers_include_hsts_in_production(tmp_path):
    production_app = create_app({
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": "a-production-secret-key-with-more-than-32-bytes",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "security-headers.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    })

    response = production_app.test_client().get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert (
        response.headers["Referrer-Policy"]
        == "strict-origin-when-cross-origin"
    )
    assert (
        response.headers["Strict-Transport-Security"]
        == "max-age=31536000"
    )


def _register_proxy_probe(app):
    from flask import request

    @app.get("/_test/proxy-state")
    def proxy_state():
        return {
            "is_secure": request.is_secure,
            "remote_addr": request.remote_addr,
            "host": request.host,
        }


def test_production_proxy_recognises_forwarded_https(tmp_path):
    production_app = create_app({
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": "a-production-secret-key-with-more-than-32-bytes",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "proxy-https.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    })
    _register_proxy_probe(production_app)

    response = production_app.test_client().get(
        "/_test/proxy-state",
        headers={"X-Forwarded-Proto": "https"},
    )

    assert response.status_code == 200
    assert response.json["is_secure"] is True


def test_production_proxy_does_not_trust_forwarded_client_ip(tmp_path):
    production_app = create_app({
        "TESTING": True,
        "APP_ENV": "production",
        "SECRET_KEY": "a-production-secret-key-with-more-than-32-bytes",
        "MFA_ENCRYPTION_KEY": TEST_MFA_KEY,
        "DATABASE_PATH": str(tmp_path / "proxy-ip.db"),
        "UPLOAD_DIR": str(tmp_path / "uploads"),
        "SEED_DEMO_DATA": False,
    })
    _register_proxy_probe(production_app)

    response = production_app.test_client().get(
        "/_test/proxy-state",
        headers={
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": "198.51.100.77",
        },
        environ_base={"REMOTE_ADDR": "203.0.113.9"},
    )

    assert response.status_code == 200
    assert response.json["remote_addr"] == "203.0.113.9"


def test_development_does_not_trust_forwarded_https(app):
    _register_proxy_probe(app)

    response = app.test_client().get(
        "/_test/proxy-state",
        headers={"X-Forwarded-Proto": "https"},
    )

    assert response.status_code == 200
    assert response.json["is_secure"] is False


def test_password_change_revokes_all_platform_sessions(app, admin_id):
    import hashlib

    with app.app_context():
        db = get_db()
        for token in ("first-session-token", "second-session-token"):
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            db.execute(
                """
                INSERT INTO platform_sessions
                (admin_id, session_token_hash, created_at, expires_at,
                 last_seen_at, mfa_verified_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (admin_id, token_hash, now(), "2099-01-01T00:00:00Z",
                 now(), now()),
            )
        db.commit()

        assert set_platform_admin_password(
            admin_id, "New-Strong-Password-123"
        )

        remaining = db.execute(
            "SELECT COUNT(*) AS total FROM platform_sessions WHERE admin_id=?",
            (admin_id,),
        ).fetchone()["total"]
        assert remaining == 0

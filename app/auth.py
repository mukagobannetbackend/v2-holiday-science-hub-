from functools import wraps
import hashlib
import hmac
import ipaddress
import secrets
from datetime import datetime, timedelta, timezone

from flask import (
    session, redirect, url_for, request, abort, current_app
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, row, audit, now


SESSION_TIMEOUT_HOURS = 12


PLATFORM_SESSION_KEYS = (
    "platform_admin_id",
    "platform_session_token",
    "pending_platform_admin_id",
    "pending_platform_login_at",
    "pending_platform_mfa_verified_at",
)


def _clear_platform_session_state():
    """Clear platform authentication without disturbing tenant login state."""
    for key in PLATFORM_SESSION_KEYS:
        session.pop(key, None)


def _session_expired(created_at):
    if not created_at:
        return True

    try:
        expiry_time = datetime.fromisoformat(
            created_at.replace("Z", "+00:00")
        )
        if expiry_time.tzinfo is None:
            expiry_time = expiry_time.replace(tzinfo=timezone.utc)

        return datetime.now(timezone.utc) - expiry_time > timedelta(
            hours=SESSION_TIMEOUT_HOURS
        )
    except (ValueError, TypeError):
        return True


def current_user():
    uid = session.get("user_id")
    organisation_id = session.get("organisation_id")

    if not uid:
        return None

    if not organisation_id:
        session.clear()
        return None

    user = row(
        """
        SELECT u.*
        FROM users u
        JOIN organisations o ON o.id = u.organisation_id
        WHERE u.id = ?
          AND u.organisation_id = ?
          AND u.is_active = 1
          AND o.status = 'active'
        """,
        (uid, organisation_id)
    )

    if not user:
        session.clear()
        return None

    if user["role"] == "student":
        token = session.get("session_token")

        if not token:
            session.clear()
            return None

        active = row(
            """
            SELECT session_token, created_at
            FROM active_sessions
            WHERE user_id = ?
              AND organisation_id = ?
            """,
            (uid, organisation_id)
        )

        if (
            not active
            or not secrets.compare_digest(active["session_token"], token)
            or _session_expired(active["created_at"])
        ):
            session.clear()
            return None

        db = get_db()
        db.execute(
            """
            UPDATE active_sessions
            SET created_at = ?
            WHERE user_id = ?
              AND organisation_id = ?
              AND session_token = ?
            """,
            (now(), uid, organisation_id, token)
        )
        db.commit()

    return user


def login_user(user):
    session.clear()
    session["user_id"] = user["id"]
    session["role"] = user["role"]
    session["organisation_id"] = user["organisation_id"]

    if user["role"] == "student":
        token = secrets.token_urlsafe(32)
        db = get_db()

        db.execute(
            """
            INSERT INTO active_sessions
                (user_id, organisation_id, session_token, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                organisation_id = excluded.organisation_id,
                session_token = excluded.session_token,
                created_at = excluded.created_at
            """,
            (user["id"], user["organisation_id"], token, now())
        )
        db.commit()

        session["session_token"] = token


def logout_user():
    uid = session.get("user_id")
    organisation_id = session.get("organisation_id")
    token = session.get("session_token")

    if uid and organisation_id and token:
        db = get_db()
        db.execute(
            """
            DELETE FROM active_sessions
            WHERE user_id = ?
              AND organisation_id = ?
              AND session_token = ?
            """,
            (uid, organisation_id, token)
        )
        db.commit()

    session.clear()


def login(organisation_code, email, password):
    if not organisation_code or not email or not password:
        return None

    organisation = row(
        """
        SELECT id
        FROM organisations
        WHERE upper(code) = upper(?)
          AND status = 'active'
        """,
        (organisation_code.strip(),)
    )

    if not organisation:
        return None

    organisation_id = organisation["id"]

    user = row(
        """
        SELECT *
        FROM users
        WHERE organisation_id = ?
          AND lower(email) = lower(?)
        """,
        (organisation_id, email.strip())
    )

    if not user or not check_password_hash(
        user["password_hash"], password
    ):
        return None

    if not user["is_active"]:
        return None

    if user["role"] == "student":
        payment = row(
            """
            SELECT status
            FROM payments
            WHERE organisation_id = ?
              AND student_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (organisation_id, user["id"])
        )

        if not payment or payment["status"] != "Approved/Paid":
            return None

    return user


def role_required(*roles):
    def dec(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()

            if not user:
                return redirect(
                    url_for("login_view", next=request.path)
                )

            if user["role"] not in roles:
                abort(403)

            if (
                user["must_change_password"]
                and request.endpoint not in {"change_password", "logout"}
            ):
                return redirect(url_for("change_password"))

            return fn(*args, **kwargs)

        return wrapped

    return dec


def student_required(fn):
    return role_required("student")(fn)


def staff_required(fn):
    return role_required("admin", "teacher")(fn)


def admin_required(fn):
    return role_required("admin")(fn)


def assigned_student(student_id=None, class_id=None):
    user = current_user()

    if not user:
        abort(403)

    target_id = student_id or user["id"]

    profile = row(
        """
        SELECT *
        FROM student_profiles
        WHERE user_id = ?
          AND organisation_id = ?
        """,
        (target_id, user["organisation_id"])
    )

    if user["role"] == "student" and (
        not profile
        or (
            class_id is not None
            and profile["class_id"] != int(class_id)
        )
    ):
        abort(403)

    return profile


def set_password(user_id, password, must_change=0):
    organisation_id = session.get("organisation_id")

    if not organisation_id:
        abort(403)

    db = get_db()

    db.execute(
        """
        UPDATE users
        SET password_hash = ?, must_change_password = ?
        WHERE id = ?
          AND organisation_id = ?
        """,
        (
            generate_password_hash(password),
            must_change,
            user_id,
            organisation_id
        )
    )
    db.commit()

    audit(user_id, "password_changed", "user", str(user_id))


# Platform Super Admin authentication is deliberately separate from tenant users.
def current_platform_admin():
    admin_id = session.get("platform_admin_id")
    token = session.get("platform_session_token")

    if not admin_id or not token:
        return None

    import hashlib

    token_hash = hashlib.sha256(token.encode()).hexdigest()
    admin = row(
        """
        SELECT a.id, a.full_name, a.email, a.is_active,
               a.must_change_password, a.mfa_enabled,
               s.expires_at, s.mfa_verified_at, s.last_seen_at
        FROM platform_admins a
        JOIN platform_sessions s ON s.admin_id = a.id
        WHERE a.id = ? AND a.is_active = 1
          AND a.mfa_enabled = 1
          AND s.session_token_hash = ?
          AND s.mfa_verified_at IS NOT NULL
        """,
        (admin_id, token_hash)
    )

    if not admin or admin["expires_at"] <= now():
        _clear_platform_session_state()
        return None

    # Record Platform Super Admin activity at most once every five minutes.
    current_time = datetime.now(timezone.utc)
    try:
        last_seen = datetime.fromisoformat(
            admin["last_seen_at"].replace("Z", "+00:00")
        )
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
    except (AttributeError, ValueError):
        last_seen = None

    if last_seen is None or current_time - last_seen >= timedelta(minutes=5):
        db = get_db()
        db.execute(
            """
            UPDATE platform_sessions
            SET last_seen_at = ?
            WHERE admin_id = ?
              AND session_token_hash = ?
              AND last_seen_at = ?
            """,
            (now(), admin_id, token_hash, admin["last_seen_at"])
        )
        db.commit()

    return admin



PLATFORM_AUTH_WINDOW_MINUTES = 15
PLATFORM_AUTH_LOCKOUT_MINUTES = 15


def _platform_client_ip():
    """Resolve a validated client IP using the trusted Render edge header."""
    fallback = request.remote_addr or "unknown"

    if current_app.config.get("APP_ENV") != "production":
        return fallback

    forwarded_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if not forwarded_ip:
        return fallback

    try:
        return str(ipaddress.ip_address(forwarded_ip))
    except ValueError:
        return fallback


def _platform_auth_buckets(purpose, identity):
    """Return HMAC-protected account/IP and IP-wide throttle buckets."""
    secret = current_app.config.get("SECRET_KEY")
    if not secret:
        raise RuntimeError("A Flask SECRET_KEY is required for auth throttling.")

    if isinstance(secret, str):
        secret = secret.encode("utf-8")

    remote_ip = _platform_client_ip()
    identity = str(identity or "unknown").strip().lower()

    values = (
        ("account_ip", f"{identity}|{remote_ip}", 5),
        ("ip_wide", remote_ip, 20),
    )

    buckets = []
    for kind, value, threshold in values:
        message = f"platform-auth:{purpose}:{kind}:{value}".encode("utf-8")
        bucket_hash = hmac.new(
            secret,
            message,
            hashlib.sha256
        ).hexdigest()

        buckets.append((bucket_hash, threshold))

    return buckets


def platform_auth_is_locked(purpose, identity):
    """Check whether any applicable database-backed bucket is locked."""
    db = get_db()
    current_time = now()

    for bucket_hash, _threshold in _platform_auth_buckets(
        purpose, identity
    ):
        record = row(
            """
            SELECT locked_until
            FROM platform_auth_throttles
            WHERE bucket_hash = ? AND purpose = ?
            """,
            (bucket_hash, purpose)
        )

        if (
            record
            and record["locked_until"]
            and record["locked_until"] > current_time
        ):
            return True

    return False


def record_platform_auth_failure(purpose, identity):
    """Atomically record one failure in each applicable throttle bucket."""
    db = get_db()
    current = datetime.now(timezone.utc).replace(microsecond=0)
    current_text = current.isoformat().replace("+00:00", "Z")

    window_start = (
        current - timedelta(minutes=PLATFORM_AUTH_WINDOW_MINUTES)
    ).isoformat().replace("+00:00", "Z")

    lock_until = (
        current + timedelta(minutes=PLATFORM_AUTH_LOCKOUT_MINUTES)
    ).isoformat().replace("+00:00", "Z")

    for bucket_hash, threshold in _platform_auth_buckets(
        purpose, identity
    ):
        db.execute(
            """
            INSERT INTO platform_auth_throttles (
                bucket_hash, purpose, failed_attempts,
                window_started_at, locked_until, updated_at
            )
            VALUES (?, ?, 1, ?, NULL, ?)
            ON CONFLICT(bucket_hash) DO UPDATE SET
                failed_attempts = CASE
                    WHEN platform_auth_throttles.window_started_at <= ?
                    THEN 1
                    ELSE platform_auth_throttles.failed_attempts + 1
                END,
                window_started_at = CASE
                    WHEN platform_auth_throttles.window_started_at <= ?
                    THEN excluded.window_started_at
                    ELSE platform_auth_throttles.window_started_at
                END,
                locked_until = CASE
                    WHEN platform_auth_throttles.window_started_at <= ?
                    THEN NULL
                    WHEN platform_auth_throttles.failed_attempts + 1 >= ?
                    THEN ?
                    ELSE platform_auth_throttles.locked_until
                END,
                updated_at = excluded.updated_at
            """,
            (
                bucket_hash,
                purpose,
                current_text,
                current_text,
                window_start,
                window_start,
                window_start,
                threshold,
                lock_until,
            )
        )

    db.commit()


def clear_platform_auth_failures(purpose, identity):
    """Clear the applicable failure counters after successful verification."""
    db = get_db()

    for bucket_hash, _threshold in _platform_auth_buckets(
        purpose, identity
    ):
        db.execute(
            """
            DELETE FROM platform_auth_throttles
            WHERE bucket_hash = ? AND purpose = ?
            """,
            (bucket_hash, purpose)
        )

    db.commit()


def _owner_invitation_buckets(identity):
    """Return HMAC-protected owner-invitation account/IP and IP buckets."""
    secret = current_app.config.get("SECRET_KEY")
    if not secret:
        raise RuntimeError(
            "A Flask SECRET_KEY is required for invitation throttling."
        )

    if isinstance(secret, str):
        secret = secret.encode("utf-8")

    remote_ip = _platform_client_ip()
    identity = str(identity or "unknown").strip().lower()

    values = (
        ("account_ip", f"{identity}|{remote_ip}", 5),
        ("ip_wide", remote_ip, 20),
    )

    buckets = []
    for kind, value, threshold in values:
        message = f"owner-invitation:{kind}:{value}".encode("utf-8")
        bucket_hash = hmac.new(
            secret,
            message,
            hashlib.sha256
        ).hexdigest()
        buckets.append((bucket_hash, threshold))

    return buckets


def owner_invitation_is_locked(identity):
    """Check whether an owner-invitation throttle bucket is locked."""
    current_time = now()

    for bucket_hash, _threshold in _owner_invitation_buckets(identity):
        record = row(
            """
            SELECT locked_until
            FROM owner_invitation_throttles
            WHERE bucket_hash = ?
            """,
            (bucket_hash,)
        )

        if (
            record
            and record["locked_until"]
            and record["locked_until"] > current_time
        ):
            return True

    return False


def record_owner_invitation_failure(identity):
    """Atomically record failed owner-invitation verification attempts."""
    db = get_db()
    current = datetime.now(timezone.utc).replace(microsecond=0)
    current_text = current.isoformat().replace("+00:00", "Z")

    window_start = (
        current - timedelta(minutes=PLATFORM_AUTH_WINDOW_MINUTES)
    ).isoformat().replace("+00:00", "Z")

    lock_until = (
        current + timedelta(minutes=PLATFORM_AUTH_LOCKOUT_MINUTES)
    ).isoformat().replace("+00:00", "Z")

    for bucket_hash, threshold in _owner_invitation_buckets(identity):
        db.execute(
            """
            INSERT INTO owner_invitation_throttles (
                bucket_hash, failed_attempts,
                window_started_at, locked_until, updated_at
            )
            VALUES (?, 1, ?, NULL, ?)
            ON CONFLICT(bucket_hash) DO UPDATE SET
                failed_attempts = CASE
                    WHEN owner_invitation_throttles.window_started_at <= ?
                    THEN 1
                    ELSE owner_invitation_throttles.failed_attempts + 1
                END,
                window_started_at = CASE
                    WHEN owner_invitation_throttles.window_started_at <= ?
                    THEN excluded.window_started_at
                    ELSE owner_invitation_throttles.window_started_at
                END,
                locked_until = CASE
                    WHEN owner_invitation_throttles.window_started_at <= ?
                    THEN NULL
                    WHEN owner_invitation_throttles.failed_attempts + 1 >= ?
                    THEN ?
                    ELSE owner_invitation_throttles.locked_until
                END,
                updated_at = excluded.updated_at
            """,
            (
                bucket_hash,
                current_text,
                current_text,
                window_start,
                window_start,
                window_start,
                threshold,
                lock_until,
            )
        )

    db.commit()


def clear_owner_invitation_failures(
    identity, commit=True, include_ip_wide=True
):
    """Clear invitation failures without unnecessarily clearing shared IP limits."""
    db = get_db()
    buckets = _owner_invitation_buckets(identity)

    # A successful redemption clears its token-specific bucket only.
    # The shared IP-wide bucket must retain unrelated failed attempts.
    if not include_ip_wide:
        buckets = buckets[:1]

    for bucket_hash, _threshold in buckets:
        db.execute(
            """
            DELETE FROM owner_invitation_throttles
            WHERE bucket_hash = ?
            """,
            (bucket_hash,)
        )

    if commit:
        db.commit()


def platform_login(email, password):
    """Verify the password and create only a short-lived pending login."""
    identity = (email or "").strip().lower() or "missing"

    if platform_auth_is_locked("password", identity):
        _clear_platform_session_state()
        return None

    if not email or not password:
        record_platform_auth_failure("password", identity)
        _clear_platform_session_state()
        return None

    admin = row(
        """
        SELECT * FROM platform_admins
        WHERE lower(email) = lower(?) AND is_active = 1
        """,
        (email.strip(),)
    )

    if not admin or not check_password_hash(admin["password_hash"], password):
        record_platform_auth_failure("password", identity)
        _clear_platform_session_state()
        return None

    clear_platform_auth_failures("password", identity)

    # Password verification alone must not create a platform session.
    _clear_platform_session_state()
    session["pending_platform_admin_id"] = admin["id"]
    session["pending_platform_login_at"] = int(
        datetime.now(timezone.utc).timestamp()
    )
    return admin


def complete_platform_login(admin_id):
    """Create an authenticated platform session after successful MFA."""
    import hashlib
    import secrets

    pending_id = session.get("pending_platform_admin_id")
    pending_at = session.get("pending_platform_login_at")
    mfa_verified_at = session.get("pending_platform_mfa_verified_at")
    current_time = int(datetime.now(timezone.utc).timestamp())

    if (
        not pending_id
        or str(pending_id) != str(admin_id)
        or not isinstance(pending_at, int)
        or current_time - pending_at > 300
        or current_time < pending_at
        or not isinstance(mfa_verified_at, int)
        or current_time - mfa_verified_at > 120
        or current_time < mfa_verified_at
    ):
        _clear_platform_session_state()
        return None

    admin = row(
        """
        SELECT id, full_name, email, is_active,
               must_change_password, mfa_enabled
        FROM platform_admins
        WHERE id = ? AND is_active = 1 AND mfa_enabled = 1
        """,
        (admin_id,)
    )

    if not admin:
        _clear_platform_session_state()
        return None

    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    created = now()
    expires = (
        datetime.now(timezone.utc) + timedelta(hours=SESSION_TIMEOUT_HOURS)
    ).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    db = get_db()
    db.execute(
        """
        INSERT INTO platform_sessions
            (admin_id, session_token_hash, created_at, expires_at,
             last_seen_at, mfa_verified_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (admin["id"], token_hash, created, expires, created, created)
    )
    db.execute(
        "UPDATE platform_admins SET last_login_at = ? WHERE id = ?",
        (created, admin["id"])
    )
    db.commit()

    _clear_platform_session_state()
    session["platform_admin_id"] = admin["id"]
    session["platform_session_token"] = token
    return admin


def set_platform_admin_password(admin_id, password):
    """Update a Platform Super Admin password and record the security event."""
    db = get_db()
    changed_at = now()

    cursor = db.execute(
        """
        UPDATE platform_admins
        SET password_hash = ?, must_change_password = 0
        WHERE id = ? AND is_active = 1
        """,
        (generate_password_hash(password), admin_id)
    )

    if cursor.rowcount != 1:
        db.rollback()
        return False

    db.execute(
        """
        INSERT INTO platform_audit_logs
            (actor_admin_id, action, target_type, target_id, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            admin_id,
            "platform_password_changed",
            "platform_admin",
            str(admin_id),
            "Platform administrator changed their password.",
            changed_at
        )
    )

    db.execute(
        "DELETE FROM platform_sessions WHERE admin_id = ?",
        (admin_id,)
    )

    db.commit()
    return True


def platform_logout():
    import hashlib

    admin_id = session.get("platform_admin_id")
    token = session.get("platform_session_token")

    if admin_id and token:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        db = get_db()
        db.execute(
            """
            DELETE FROM platform_sessions
            WHERE admin_id = ? AND session_token_hash = ?
            """,
            (admin_id, token_hash)
        )
        db.commit()

    _clear_platform_session_state()


def platform_admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        admin = current_platform_admin()
        if not admin:
            return redirect(url_for("platform_login_view", next=request.path))

        allowed_endpoints = {
            "platform_change_password_view",
            "platform_logout_view",
        }
        if admin["must_change_password"] and request.endpoint not in allowed_endpoints:
            return redirect(url_for("platform_change_password_view"))

        return fn(*args, **kwargs)

    return wrapped

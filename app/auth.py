from functools import wraps
import secrets
from datetime import datetime, timedelta, timezone

from flask import session, redirect, url_for, request, abort
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, row, audit, now


SESSION_TIMEOUT_HOURS = 12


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
               a.must_change_password, s.expires_at
        FROM platform_admins a
        JOIN platform_sessions s ON s.admin_id = a.id
        WHERE a.id = ? AND a.is_active = 1
          AND s.session_token_hash = ?
        """,
        (admin_id, token_hash)
    )

    if not admin or admin["expires_at"] <= now():
        session.clear()
        return None

    return admin


def platform_login(email, password):
    import hashlib
    import secrets
    from datetime import datetime, timedelta, timezone

    from werkzeug.security import check_password_hash

    if not email or not password:
        return None

    admin = row(
        """
        SELECT * FROM platform_admins
        WHERE lower(email) = lower(?) AND is_active = 1
        """,
        (email.strip(),)
    )

    if not admin or not check_password_hash(admin["password_hash"], password):
        return None

    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    created = now()
    expires = (
        datetime.now(timezone.utc) + timedelta(hours=12)
    ).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    db = get_db()
    db.execute(
        """
        INSERT INTO platform_sessions
            (admin_id, session_token_hash, created_at, expires_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (admin["id"], token_hash, created, expires, created)
    )
    db.execute(
        "UPDATE platform_admins SET last_login_at = ? WHERE id = ?",
        (created, admin["id"])
    )
    db.commit()

    session.clear()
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

    session.clear()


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

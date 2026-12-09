"""Security helpers for Platform Super Admin multi-factor authentication."""

import base64
import hmac
import io
import os
import re
import secrets
import time

import pyotp
import qrcode

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, row, now


def _fernet():
    key = (
        current_app.config.get("MFA_ENCRYPTION_KEY")
        or os.getenv("MFA_ENCRYPTION_KEY")
    )

    if not key:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY is required for Platform Super Admin MFA."
        )

    try:
        return Fernet(key.encode("utf-8"))
    except (TypeError, ValueError):
        raise RuntimeError("MFA_ENCRYPTION_KEY is invalid.") from None


def encrypt_mfa_secret(secret):
    return _fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_mfa_secret(encrypted_secret):
    try:
        return _fernet().decrypt(
            encrypted_secret.encode("ascii")
        ).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        raise RuntimeError(
            "Could not decrypt the stored Platform MFA secret."
        ) from None


def _matching_totp_step(secret, code):
    """Return the matching TOTP time step, or None."""
    if not re.fullmatch(r"[0-9]{6}", str(code or "")):
        return None

    totp = pyotp.TOTP(secret)
    current_step = int(time.time()) // totp.interval

    for step in (current_step - 1, current_step, current_step + 1):
        expected = totp.at(step * totp.interval)
        if hmac.compare_digest(expected, str(code)):
            return step

    return None


def _consume_totp_step(admin_id, step):
    """Atomically reject a TOTP step that has already been used."""
    db = get_db()
    cursor = db.execute(
        """
        UPDATE platform_admins
        SET mfa_last_used_step = ?
        WHERE id = ?
          AND mfa_enabled = 1
          AND (
              mfa_last_used_step IS NULL
              OR mfa_last_used_step < ?
          )
        """,
        (step, admin_id, step)
    )

    if cursor.rowcount != 1:
        db.rollback()
        return False

    db.commit()
    return True


def start_mfa_setup(admin_id):
    """Create an encrypted pending secret and a locally generated QR code."""
    admin = row(
        """
        SELECT id, email, mfa_enabled, mfa_pending_secret_encrypted
        FROM platform_admins
        WHERE id = ? AND is_active = 1
        """,
        (admin_id,)
    )

    if not admin or admin["mfa_enabled"]:
        raise ValueError("MFA setup is not available for this account.")

    if admin["mfa_pending_secret_encrypted"]:
        # Keep the same secret when the setup page is refreshed or revisited.
        secret = decrypt_mfa_secret(
            admin["mfa_pending_secret_encrypted"]
        )
    else:
        # Only one concurrent setup request can create the pending secret.
        candidate_secret = pyotp.random_base32()
        encrypted_secret = encrypt_mfa_secret(candidate_secret)

        db = get_db()
        db.execute(
            """
            UPDATE platform_admins
            SET mfa_pending_secret_encrypted = ?
            WHERE id = ?
              AND is_active = 1
              AND mfa_enabled = 0
              AND mfa_pending_secret_encrypted IS NULL
            """,
            (encrypted_secret, admin_id)
        )
        db.commit()

        # Read back the winning value in case another request set it first.
        pending = row(
            """
            SELECT mfa_pending_secret_encrypted
            FROM platform_admins
            WHERE id = ? AND is_active = 1 AND mfa_enabled = 0
            """,
            (admin_id,)
        )

        if not pending or not pending["mfa_pending_secret_encrypted"]:
            raise ValueError("Unable to initialize MFA setup.")

        secret = decrypt_mfa_secret(
            pending["mfa_pending_secret_encrypted"]
        )

    uri = pyotp.TOTP(secret).provisioning_uri(
        name=admin["email"],
        issuer_name="Holiday Science Hub"
    )

    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")

    qr_data_uri = (
        "data:image/png;base64,"
        + base64.b64encode(buffer.getvalue()).decode("ascii")
    )

    return {
        "secret": secret,
        "provisioning_uri": uri,
        "qr_data_uri": qr_data_uri,
    }


def activate_mfa(admin_id, code):
    """Verify the initial code, activate MFA and issue one-time recovery codes."""
    admin = row(
        """
        SELECT id, mfa_enabled, mfa_pending_secret_encrypted
        FROM platform_admins
        WHERE id = ? AND is_active = 1
        """,
        (admin_id,)
    )

    if (
        not admin
        or admin["mfa_enabled"]
        or not admin["mfa_pending_secret_encrypted"]
    ):
        return None

    secret = decrypt_mfa_secret(
        admin["mfa_pending_secret_encrypted"]
    )
    step = _matching_totp_step(secret, code)

    if step is None:
        return None

    timestamp = now()
    db = get_db()

    cursor = db.execute(
        """
        UPDATE platform_admins
        SET mfa_enabled = 1,
            mfa_secret_encrypted = mfa_pending_secret_encrypted,
            mfa_pending_secret_encrypted = NULL,
            mfa_verified_at = ?,
            mfa_last_used_step = ?
        WHERE id = ?
          AND is_active = 1
          AND mfa_enabled = 0
          AND mfa_pending_secret_encrypted IS NOT NULL
        """,
        (timestamp, step, admin_id)
    )

    if cursor.rowcount != 1:
        db.rollback()
        return None

    recovery_codes = [
        secrets.token_hex(8).upper()
        for _ in range(10)
    ]

    db.execute(
        "DELETE FROM platform_mfa_recovery_codes WHERE admin_id = ?",
        (admin_id,)
    )

    for code_value in recovery_codes:
        db.execute(
            """
            INSERT INTO platform_mfa_recovery_codes
                (admin_id, code_hash, created_at, used_at)
            VALUES (?, ?, ?, NULL)
            """,
            (
                admin_id,
                generate_password_hash(code_value),
                timestamp
            )
        )

    db.commit()
    return recovery_codes


def verify_platform_totp(admin_id, code):
    """Verify a login code and atomically prevent TOTP replay."""
    admin = row(
        """
        SELECT mfa_secret_encrypted, mfa_enabled
        FROM platform_admins
        WHERE id = ? AND is_active = 1
        """,
        (admin_id,)
    )

    if (
        not admin
        or not admin["mfa_enabled"]
        or not admin["mfa_secret_encrypted"]
    ):
        return False

    secret = decrypt_mfa_secret(admin["mfa_secret_encrypted"])
    step = _matching_totp_step(secret, code)

    if step is None:
        return False

    return _consume_totp_step(admin_id, step)


def verify_platform_recovery_code(admin_id, supplied_code):
    """Consume a recovery code once; only its password hash is stored."""
    supplied_code = str(supplied_code or "").strip().upper()

    if not re.fullmatch(r"[A-F0-9]{16}", supplied_code):
        return False

    db = get_db()
    recovery_codes = db.execute(
        """
        SELECT id, code_hash
        FROM platform_mfa_recovery_codes
        WHERE admin_id = ? AND used_at IS NULL
        ORDER BY id
        """,
        (admin_id,)
    ).fetchall()

    for recovery in recovery_codes:
        if not check_password_hash(
            recovery["code_hash"], supplied_code
        ):
            continue

        cursor = db.execute(
            """
            UPDATE platform_mfa_recovery_codes
            SET used_at = ?
            WHERE id = ? AND admin_id = ? AND used_at IS NULL
            """,
            (now(), recovery["id"], admin_id)
        )

        if cursor.rowcount == 1:
            db.commit()
            return True

        db.rollback()
        return False

    return False

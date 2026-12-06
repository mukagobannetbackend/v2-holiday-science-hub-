def upgrade(db):
    admin_columns = {
        "mfa_enabled": "INTEGER NOT NULL DEFAULT 0",
        "mfa_secret_encrypted": "TEXT",
        "mfa_pending_secret_encrypted": "TEXT",
        "mfa_verified_at": "TEXT",
        "mfa_last_used_step": "BIGINT",
    }

    session_columns = {
        "mfa_verified_at": "TEXT",
    }

    if db.is_postgres:
        for name, definition in admin_columns.items():
            db.execute(
                f"ALTER TABLE platform_admins "
                f"ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

        for name, definition in session_columns.items():
            db.execute(
                f"ALTER TABLE platform_sessions "
                f"ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

        db.execute("""
            CREATE TABLE IF NOT EXISTS platform_mfa_recovery_codes (
                id BIGSERIAL PRIMARY KEY,
                admin_id BIGINT NOT NULL
                    REFERENCES platform_admins(id) ON DELETE CASCADE,
                code_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                used_at TEXT
            )
        """)
    else:
        existing_admin_columns = {
            record["name"]
            for record in db.execute(
                "PRAGMA table_info(platform_admins)"
            ).fetchall()
        }

        for name, definition in admin_columns.items():
            if name not in existing_admin_columns:
                db.execute(
                    f"ALTER TABLE platform_admins "
                    f"ADD COLUMN {name} {definition}"
                )

        existing_session_columns = {
            record["name"]
            for record in db.execute(
                "PRAGMA table_info(platform_sessions)"
            ).fetchall()
        }

        for name, definition in session_columns.items():
            if name not in existing_session_columns:
                db.execute(
                    f"ALTER TABLE platform_sessions "
                    f"ADD COLUMN {name} {definition}"
                )

        db.execute("""
            CREATE TABLE IF NOT EXISTS platform_mfa_recovery_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id INTEGER NOT NULL
                    REFERENCES platform_admins(id) ON DELETE CASCADE,
                code_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                used_at TEXT
            )
        """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_platform_mfa_recovery_admin
        ON platform_mfa_recovery_codes(admin_id, used_at)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_platform_sessions_mfa
        ON platform_sessions(admin_id, mfa_verified_at)
    """)

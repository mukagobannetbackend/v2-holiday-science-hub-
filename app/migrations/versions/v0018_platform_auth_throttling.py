def upgrade(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS platform_auth_throttles (
            bucket_hash TEXT PRIMARY KEY,
            purpose TEXT NOT NULL
                CHECK (
                    purpose IN (
                        'password',
                        'mfa',
                        'mfa_enrollment'
                    )
                ),
            failed_attempts INTEGER NOT NULL DEFAULT 0
                CHECK (failed_attempts >= 0),
            window_started_at TEXT NOT NULL,
            locked_until TEXT,
            updated_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_platform_auth_throttles_locked_until
        ON platform_auth_throttles(locked_until)
    """)

def upgrade(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS owner_invitation_throttles (
            bucket_hash TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0
                CHECK (failed_attempts >= 0),
            window_started_at TEXT NOT NULL,
            locked_until TEXT,
            updated_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_owner_invitation_throttles_locked_until
        ON owner_invitation_throttles(locked_until)
    """)

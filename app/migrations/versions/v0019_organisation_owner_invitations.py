def upgrade(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS organisation_owner_invitations (
            id INTEGER PRIMARY KEY,
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_by INTEGER NOT NULL
                REFERENCES platform_admins(id) ON DELETE RESTRICT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            revoked_at TEXT,
            FOREIGN KEY (organisation_id, user_id)
                REFERENCES users(organisation_id, id)
                ON DELETE CASCADE
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_owner_invitations_org_user
        ON organisation_owner_invitations(organisation_id, user_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_owner_invitations_expiry
        ON organisation_owner_invitations(expires_at)
    """)

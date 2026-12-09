def upgrade(db):
    # Platform-wide settings, including the configurable grace period.
    db.execute("""
        CREATE TABLE IF NOT EXISTS platform_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL,
            updated_by INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            updated_at TEXT NOT NULL
        )
    """)

    # Seed the initial grace period without overwriting an existing setting.
    db.execute("""
        INSERT INTO platform_settings
            (setting_key, setting_value, updated_at)
        VALUES ('grace_period_days', '7', CURRENT_TIMESTAMP)
        ON CONFLICT(setting_key) DO NOTHING
    """)

    # Each published terms version is retained as an immutable record.
    db.execute("""
        CREATE TABLE IF NOT EXISTS platform_terms_versions (
            version TEXT PRIMARY KEY,
            terms_text TEXT NOT NULL,
            published_by INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            published_at TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 0
                CHECK (is_current IN (0, 1))
        )
    """)

    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_platform_terms_one_current
        ON platform_terms_versions(is_current)
        WHERE is_current = 1
    """)

    # An organisation can accept each published version once.
    # The composite FK ensures the accepting user belongs to that tenant.
    db.execute("""
        CREATE TABLE IF NOT EXISTS organisation_terms_acceptances (
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE RESTRICT,
            terms_version TEXT NOT NULL
                REFERENCES platform_terms_versions(version)
                ON DELETE RESTRICT,
            accepted_by_user_id INTEGER NOT NULL,
            accepted_at TEXT NOT NULL,
            PRIMARY KEY (organisation_id, terms_version),
            FOREIGN KEY (organisation_id, accepted_by_user_id)
                REFERENCES users(organisation_id, id)
                ON DELETE RESTRICT
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_terms_acceptances_user
        ON organisation_terms_acceptances(accepted_by_user_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_terms_acceptances_version
        ON organisation_terms_acceptances(terms_version, accepted_at)
    """)

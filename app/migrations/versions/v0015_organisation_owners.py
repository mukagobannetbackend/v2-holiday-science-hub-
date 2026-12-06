def upgrade(db):
    # A composite unique index allows the database to verify that an
    # organisation owner belongs to the organisation they are assigned to.
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_users_organisation_id_id
        ON users(organisation_id, id)
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS organisation_owners (
            organisation_id INTEGER PRIMARY KEY
                REFERENCES organisations(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            FOREIGN KEY (organisation_id, user_id)
                REFERENCES users(organisation_id, id)
                ON DELETE RESTRICT
        )
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_organisation_owners_user
        ON organisation_owners(user_id)
    """)

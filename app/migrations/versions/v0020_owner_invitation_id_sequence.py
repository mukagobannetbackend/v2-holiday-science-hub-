def upgrade(db):
    # SQLite INTEGER PRIMARY KEY already generates IDs automatically.
    if not db.is_postgres:
        return

    db.execute("""
        CREATE SEQUENCE IF NOT EXISTS
        organisation_owner_invitations_id_seq
    """)

    db.execute("""
        SELECT setval(
            'organisation_owner_invitations_id_seq',
            COALESCE(
                (SELECT MAX(id) FROM organisation_owner_invitations),
                0
            ) + 1,
            false
        )
    """)

    db.execute("""
        ALTER TABLE organisation_owner_invitations
        ALTER COLUMN id
        SET DEFAULT nextval(
            'organisation_owner_invitations_id_seq'::regclass
        )
    """)

    db.execute("""
        ALTER SEQUENCE organisation_owner_invitations_id_seq
        OWNED BY organisation_owner_invitations.id
    """)

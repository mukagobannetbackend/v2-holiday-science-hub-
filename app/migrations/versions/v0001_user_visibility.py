def upgrade(db):
    if db.is_postgres:
        column = db.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = 'users'
              AND column_name = 'is_hidden'
            """
        ).fetchone()

        exists = column is not None

    else:
        columns = db.execute(
            "PRAGMA table_info(users)"
        ).fetchall()

        exists = any(
            column["name"] == "is_hidden"
            for column in columns
        )

    if not exists:
        db.execute(
            """
            ALTER TABLE users
            ADD COLUMN is_hidden INTEGER NOT NULL DEFAULT 0
            """
        )

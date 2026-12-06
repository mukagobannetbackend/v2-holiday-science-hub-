def upgrade(db):
    if db.is_postgres:
        column = db.execute(
            """
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = 'answers'
              AND column_name = 'drawing_file'
            """
        ).fetchone()
        if column is None:
            db.execute(
                "ALTER TABLE answers ADD COLUMN drawing_file TEXT"
            )
    else:
        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(answers)"
            ).fetchall()
        }
        if "drawing_file" not in columns:
            db.execute(
                "ALTER TABLE answers ADD COLUMN drawing_file TEXT"
            )

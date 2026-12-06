def _assert_no_duplicates(db, table, column):
    duplicate = db.execute(
        f"""
        SELECT organisation_id, {column}, COUNT(*) AS total
        FROM {table}
        GROUP BY organisation_id, {column}
        HAVING COUNT(*) > 1
        LIMIT 1
        """
    ).fetchone()

    if duplicate:
        raise RuntimeError(
            f"Cannot apply tenant uniqueness to {table}.{column}: "
            f"duplicate value {duplicate[column]!r} in "
            f"organisation {duplicate['organisation_id']}."
        )


def _upgrade_sqlite(db):
    if db.execute("PRAGMA foreign_keys").fetchone()[0]:
        raise RuntimeError(
            "SQLite foreign keys must be disabled by the migration runner "
            "before rebuilding tenant-scoped tables."
        )

    db.execute("""
        CREATE TABLE users_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            phone TEXT,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
                CHECK(role IN ('admin','teacher','student')),
            is_active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            is_hidden INTEGER NOT NULL DEFAULT 0,
            organisation_id INTEGER REFERENCES organisations(id),
            UNIQUE (organisation_id, email)
        )
    """)
    db.execute("""
        INSERT INTO users_new (
            id, full_name, email, phone, password_hash, role,
            is_active, must_change_password, created_at,
            is_hidden, organisation_id
        )
        SELECT
            id, full_name, email, phone, password_hash, role,
            is_active, must_change_password, created_at,
            is_hidden, organisation_id
        FROM users
    """)
    db.execute("DROP TABLE users")
    db.execute("ALTER TABLE users_new RENAME TO users")

    db.execute("""
        CREATE TABLE classes_new (
            id INTEGER PRIMARY KEY,
            level TEXT NOT NULL,
            name TEXT NOT NULL,
            organisation_id INTEGER REFERENCES organisations(id),
            UNIQUE (organisation_id, name)
        )
    """)
    db.execute("""
        INSERT INTO classes_new (id, level, name, organisation_id)
        SELECT id, level, name, organisation_id
        FROM classes
    """)
    db.execute("DROP TABLE classes")
    db.execute("ALTER TABLE classes_new RENAME TO classes")

    db.execute("""
        CREATE TABLE subjects_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            organisation_id INTEGER REFERENCES organisations(id),
            UNIQUE (organisation_id, name)
        )
    """)
    db.execute("""
        INSERT INTO subjects_new (id, name, organisation_id)
        SELECT id, name, organisation_id
        FROM subjects
    """)
    db.execute("DROP TABLE subjects")
    db.execute("ALTER TABLE subjects_new RENAME TO subjects")

    for table in ("users", "classes", "subjects"):
        db.execute(
            f"""
            CREATE INDEX idx_{table}_organisation_id
            ON {table}(organisation_id)
            """
        )


def _upgrade_postgres(db):
    constraints = (
        ("users", "email"),
        ("classes", "name"),
        ("subjects", "name"),
    )

    for table, column in constraints:
        found = db.execute(
            """
            SELECT constraint_info.conname
            FROM pg_constraint AS constraint_info
            JOIN pg_attribute AS column_info
              ON column_info.attrelid = constraint_info.conrelid
             AND column_info.attnum = ANY(constraint_info.conkey)
            WHERE constraint_info.conrelid = to_regclass(?)
              AND constraint_info.contype = 'u'
              AND array_length(constraint_info.conkey, 1) = 1
              AND column_info.attname = ?
            """,
            (table, column),
        ).fetchall()

        for constraint in found:
            name = constraint["conname"].replace('"', '""')
            db.execute(
                f'ALTER TABLE {table} DROP CONSTRAINT "{name}"'
            )

    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_users_organisation_email
        ON users(organisation_id, email)
    """)
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_classes_organisation_name
        ON classes(organisation_id, name)
    """)
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS uq_subjects_organisation_name
        ON subjects(organisation_id, name)
    """)


def upgrade(db):
    for table, column in (
        ("users", "email"),
        ("classes", "name"),
        ("subjects", "name"),
    ):
        _assert_no_duplicates(db, table, column)

    if db.is_postgres:
        _upgrade_postgres(db)
    else:
        _upgrade_sqlite(db)


upgrade.requires_sqlite_foreign_keys_off = True

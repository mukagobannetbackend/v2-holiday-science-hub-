def _assert_all_records_have_organisations(db):
    for table in ("users", "classes", "subjects"):
        missing = db.execute(
            f"""
            SELECT COUNT(*) AS total
            FROM {table}
            WHERE organisation_id IS NULL
            """
        ).fetchone()["total"]

        if missing:
            raise RuntimeError(
                f"Cannot require organisation ownership: "
                f"{table} contains {missing} records without organisation_id."
            )


def _upgrade_postgres(db):
    for table in ("users", "classes", "subjects"):
        db.execute(
            f"""
            ALTER TABLE {table}
            ALTER COLUMN organisation_id SET NOT NULL
            """
        )


def _upgrade_sqlite(db):
    if db.execute("PRAGMA foreign_keys").fetchone()[0]:
        raise RuntimeError(
            "SQLite foreign keys must be disabled by the migration runner "
            "before rebuilding tenant-owned tables."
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
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id),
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
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id),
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
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id),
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


def upgrade(db):
    _assert_all_records_have_organisations(db)

    if db.is_postgres:
        _upgrade_postgres(db)
    else:
        _upgrade_sqlite(db)


upgrade.requires_sqlite_foreign_keys_off = True

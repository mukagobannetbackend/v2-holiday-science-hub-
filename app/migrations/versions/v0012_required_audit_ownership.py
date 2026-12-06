def _assert_all_audit_records_have_organisations(db):
    missing = db.execute(
        """
        SELECT COUNT(*) AS total
        FROM audit_logs
        WHERE organisation_id IS NULL
        """
    ).fetchone()["total"]

    if missing:
        raise RuntimeError(
            "Cannot require audit ownership: "
            f"audit_logs contains {missing} records without organisation_id."
        )


def _upgrade_postgres(db):
    db.execute(
        """
        ALTER TABLE audit_logs
        ALTER COLUMN organisation_id SET NOT NULL
        """
    )


def _upgrade_sqlite(db):
    if db.execute("PRAGMA foreign_keys").fetchone()[0]:
        raise RuntimeError(
            "SQLite foreign keys must be disabled by the migration runner "
            "before rebuilding audit_logs."
        )

    db.execute("""
        CREATE TABLE audit_logs_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id INTEGER,
            action TEXT,
            target_type TEXT,
            target_id TEXT,
            details TEXT,
            created_at TEXT NOT NULL,
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id)
        )
    """)

    db.execute("""
        INSERT INTO audit_logs_new (
            id, actor_id, action, target_type, target_id,
            details, created_at, organisation_id
        )
        SELECT
            id, actor_id, action, target_type, target_id,
            details, created_at, organisation_id
        FROM audit_logs
    """)

    db.execute("DROP TABLE audit_logs")
    db.execute("ALTER TABLE audit_logs_new RENAME TO audit_logs")

    db.execute("""
        CREATE INDEX idx_audit_logs_organisation_id
        ON audit_logs(organisation_id)
    """)


def upgrade(db):
    _assert_all_audit_records_have_organisations(db)

    if db.is_postgres:
        _upgrade_postgres(db)
    else:
        _upgrade_sqlite(db)


upgrade.requires_sqlite_foreign_keys_off = True

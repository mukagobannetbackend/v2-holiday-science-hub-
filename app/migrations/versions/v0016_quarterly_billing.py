def _upgrade_sqlite(db):
    if db.execute("PRAGMA foreign_keys").fetchone()[0]:
        raise RuntimeError(
            "SQLite foreign keys must be disabled by the migration runner "
            "before rebuilding subscription_plans."
        )

    db.execute("""
        CREATE TABLE subscription_plans_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            amount NUMERIC(14,2) NOT NULL CHECK(amount >= 0),
            currency TEXT NOT NULL DEFAULT 'UGX',
            billing_interval TEXT NOT NULL
                CHECK(billing_interval IN ('monthly', 'quarterly', 'annual')),
            max_students INTEGER,
            max_staff INTEGER,
            storage_limit_mb INTEGER,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)

    db.execute("""
        INSERT INTO subscription_plans_new (
            id, name, description, amount, currency, billing_interval,
            max_students, max_staff, storage_limit_mb, is_active, created_at
        )
        SELECT
            id, name, description, amount, currency, billing_interval,
            max_students, max_staff, storage_limit_mb, is_active, created_at
        FROM subscription_plans
    """)

    db.execute("DROP TABLE subscription_plans")
    db.execute(
        "ALTER TABLE subscription_plans_new RENAME TO subscription_plans"
    )


def _upgrade_postgres(db):
    constraints = db.execute("""
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = to_regclass('subscription_plans')
          AND contype = 'c'
          AND position('billing_interval' in pg_get_constraintdef(oid)) > 0
    """).fetchall()

    for constraint in constraints:
        name = constraint["conname"].replace('"', '""')
        db.execute(
            f'ALTER TABLE subscription_plans DROP CONSTRAINT "{name}"'
        )

    db.execute("""
        ALTER TABLE subscription_plans
        ADD CONSTRAINT subscription_plans_billing_interval_check
        CHECK (billing_interval IN ('monthly', 'quarterly', 'annual'))
    """)


def upgrade(db):
    if db.is_postgres:
        _upgrade_postgres(db)
    else:
        _upgrade_sqlite(db)


upgrade.requires_sqlite_foreign_keys_off = True

def upgrade(db):
    column_exists = False

    if db.is_postgres:
        column_exists = db.execute("""
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = 'subscriptions'
              AND column_name = 'max_students_snapshot'
        """).fetchone() is not None

        if not column_exists:
            db.execute("""
                ALTER TABLE subscriptions
                ADD COLUMN IF NOT EXISTS max_students_snapshot INTEGER
            """)
    else:
        columns = db.execute(
            "PRAGMA table_info(subscriptions)"
        ).fetchall()

        column_exists = any(
            column["name"] == "max_students_snapshot"
            for column in columns
        )

        if not column_exists:
            db.execute("""
                ALTER TABLE subscriptions
                ADD COLUMN max_students_snapshot INTEGER
            """)

    # Backfill exactly once. NULL remains a valid unlimited entitlement
    # after this migration has initially populated the new column.
    if not column_exists:
        db.execute("""
            UPDATE subscriptions
            SET max_students_snapshot = (
                SELECT max_students
                FROM subscription_plans
                WHERE subscription_plans.id = subscriptions.plan_id
            )
        """)

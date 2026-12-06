def _has_column(db, table, column):
    if db.is_postgres:
        result = db.execute(
            """
            SELECT 1
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = ?
              AND column_name = ?
            """,
            (table, column)
        ).fetchone()
        return result is not None

    columns = db.execute(
        f"PRAGMA table_info({table})"
    ).fetchall()
    return any(col["name"] == column for col in columns)


def upgrade(db):
    # Do not assume which existing administrator owns the organisation.
    # Contact details will be updated after the intended account is verified.
    contact_name = "Unassigned"
    contact_email = "unassigned@holidayhub.local"

    # Establish the first organisation without duplicating it on retries.
    db.execute(
        """
        INSERT INTO organisations
            (name, code, status, contact_name, contact_email, created_at)
        VALUES
            (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(code) DO NOTHING
        """,
        (
            "Holiday Science Hub",
            "HOLIDAYSCIENCE",
            "active",
            contact_name,
            contact_email,
        )
    )

    organisation = db.execute(
        "SELECT id FROM organisations WHERE code = ?",
        ("HOLIDAYSCIENCE",)
    ).fetchone()

    if not organisation:
        raise RuntimeError("Could not establish the first organisation.")

    organisation_id = organisation["id"]

    # Add ownership to the core identity and reference tables.
    for table in ("users", "classes", "subjects"):
        if not _has_column(db, table, "organisation_id"):
            db.execute(
                f"""
                ALTER TABLE {table}
                ADD COLUMN organisation_id INTEGER
                REFERENCES organisations(id)
                """
            )

        # Preserve and assign every existing record to the first organisation.
        db.execute(
            f"""
            UPDATE {table}
            SET organisation_id = ?
            WHERE organisation_id IS NULL
            """,
            (organisation_id,)
        )

        db.execute(
            f"""
            CREATE INDEX IF NOT EXISTS
            idx_{table}_organisation_id
            ON {table}(organisation_id)
            """
        )

from __future__ import annotations

from datetime import datetime, timezone


def _timestamp():
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def apply_migrations(db, migrations):
    ordered_migrations = sorted(
        migrations,
        key=lambda migration: migration[0],
    )

    seen_versions = set()

    for version, description, upgrade in ordered_migrations:
        if version in seen_versions:
            raise ValueError(
                f"Duplicate migration version: {version}"
            )
        seen_versions.add(version)

    db.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    db.commit()

    for version, description, upgrade in ordered_migrations:
        applied = db.execute(
            "SELECT version FROM schema_migrations WHERE version=?",
            (version,),
        ).fetchone()

        # End the lookup transaction before explicitly beginning
        # the migration transaction (required for PostgreSQL).
        db.commit()

        if applied is not None:
            continue

        try:
            db.execute("BEGIN")
            upgrade(db)

            db.execute(
                """
                INSERT INTO schema_migrations
                (version, description, applied_at)
                VALUES (?, ?, ?)
                """,
                (version, description, _timestamp()),
            )

            db.commit()

        except Exception:
            db.rollback()
            raise

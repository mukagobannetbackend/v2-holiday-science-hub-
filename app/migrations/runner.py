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

        requires_sqlite_fk_rebuild = (
            not db.is_postgres
            and getattr(
                upgrade,
                "requires_sqlite_foreign_keys_off",
                False,
            )
        )
        foreign_keys_were_enabled = False

        try:
            if requires_sqlite_fk_rebuild:
                foreign_keys_were_enabled = bool(
                    db.execute("PRAGMA foreign_keys").fetchone()[0]
                )

                if foreign_keys_were_enabled:
                    db.execute("PRAGMA foreign_keys=OFF")

                    if db.execute(
                        "PRAGMA foreign_keys"
                    ).fetchone()[0]:
                        raise RuntimeError(
                            "Could not disable SQLite foreign keys "
                            "before the table rebuild."
                        )

            db.execute("BEGIN")
            upgrade(db)

            if requires_sqlite_fk_rebuild:
                violations = db.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()

                if violations:
                    raise RuntimeError(
                        "Migration created SQLite foreign-key violations: "
                        f"{[tuple(row) for row in violations[:5]]}"
                    )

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

        finally:
            if (
                requires_sqlite_fk_rebuild
                and foreign_keys_were_enabled
            ):
                db.execute("PRAGMA foreign_keys=ON")

                if not db.execute(
                    "PRAGMA foreign_keys"
                ).fetchone()[0]:
                    raise RuntimeError(
                        "SQLite foreign-key enforcement could not "
                        "be restored after migration."
                    )

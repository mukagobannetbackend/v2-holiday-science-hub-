from .v0005_organisation_ownership import _has_column


TENANT_TABLES = (
    "student_profiles",
    "payments",
    "resources",
    "download_requests",
    "lessons",
    "announcements",
    "notifications",
    "tests",
    "questions",
    "submissions",
    "answers",
    "marks",
    "test_marking_guides",
    "test_download_requests",
    "videos",
    "staff_profiles",
    "audit_logs",
    "answer_annotations",
    "submission_releases",
    "resource_access_grants",
    "active_sessions",
)


def upgrade(db):
    organisation = db.execute(
        "SELECT id FROM organisations WHERE code=?",
        ("HOLIDAYSCIENCE",),
    ).fetchone()

    if not organisation:
        raise RuntimeError(
            "The HOLIDAYSCIENCE organisation must exist before "
            "remaining ownership can be assigned."
        )

    organisation_id = organisation["id"]

    for table in TENANT_TABLES:
        if not _has_column(db, table, "organisation_id"):
            db.execute(
                f"""
                ALTER TABLE {table}
                ADD COLUMN organisation_id INTEGER
                REFERENCES organisations(id)
                """
            )

        db.execute(
            f"""
            UPDATE {table}
            SET organisation_id=?
            WHERE organisation_id IS NULL
            """,
            (organisation_id,),
        )

        db.execute(
            f"""
            CREATE INDEX IF NOT EXISTS
            idx_{table}_organisation_id
            ON {table}(organisation_id)
            """
        )

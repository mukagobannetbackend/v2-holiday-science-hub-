def upgrade(db):
    # A composite unique key allows schedules to enforce tenant ownership.
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_submissions_id_organisation
        ON submissions(id, organisation_id)
    """)

    if db.is_postgres:
        db.execute("""
            CREATE TABLE IF NOT EXISTS submission_release_schedules (
                id BIGSERIAL PRIMARY KEY,
                submission_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                scheduled_at TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'released', 'cancelled')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                released_at TEXT,
                cancelled_at TEXT,
                FOREIGN KEY (submission_id, organisation_id)
                    REFERENCES submissions(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)
    else:
        db.execute("""
            CREATE TABLE IF NOT EXISTS submission_release_schedules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                submission_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                scheduled_at TEXT NOT NULL,
                created_by INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'released', 'cancelled')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                released_at TEXT,
                cancelled_at TEXT,
                FOREIGN KEY (submission_id, organisation_id)
                    REFERENCES submissions(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)

    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_pending_submission_release_schedule
        ON submission_release_schedules(submission_id, organisation_id)
        WHERE status = 'pending'
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_submission_release_schedules_due
        ON submission_release_schedules(status, scheduled_at)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_submission_release_schedules_org
        ON submission_release_schedules(organisation_id, status)
    """)

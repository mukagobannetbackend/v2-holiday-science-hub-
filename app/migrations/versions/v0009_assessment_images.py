def upgrade(db):
    if db.is_postgres:
        db.execute("""
            ALTER TABLE questions
            ADD COLUMN IF NOT EXISTS allow_drawing INTEGER NOT NULL DEFAULT 0
        """)
        db.execute("""
            ALTER TABLE questions
            ADD COLUMN IF NOT EXISTS allow_paper_upload INTEGER NOT NULL DEFAULT 0
        """)
    else:
        columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(questions)"
            ).fetchall()
        }

        if "allow_drawing" not in columns:
            db.execute("""
                ALTER TABLE questions
                ADD COLUMN allow_drawing INTEGER NOT NULL DEFAULT 0
            """)

        if "allow_paper_upload" not in columns:
            db.execute("""
                ALTER TABLE questions
                ADD COLUMN allow_paper_upload INTEGER NOT NULL DEFAULT 0
            """)

    # These unique indexes allow the attachment tables to enforce
    # organisation ownership through composite foreign keys.
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_questions_id_organisation
        ON questions(id, organisation_id)
    """)

    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_answers_id_organisation
        ON answers(id, organisation_id)
    """)

    if db.is_postgres:
        db.execute("""
            CREATE TABLE IF NOT EXISTS question_reference_images (
                id BIGSERIAL PRIMARY KEY,
                question_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                storage_key TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                display_order INTEGER NOT NULL DEFAULT 0,
                uploaded_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (question_id, organisation_id)
                    REFERENCES questions(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS answer_drawings (
                id BIGSERIAL PRIMARY KEY,
                answer_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                storage_key TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                page_number INTEGER NOT NULL DEFAULT 1,
                uploaded_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (answer_id, organisation_id)
                    REFERENCES answers(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)
    else:
        db.execute("""
            CREATE TABLE IF NOT EXISTS question_reference_images (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                question_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                storage_key TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                display_order INTEGER NOT NULL DEFAULT 0,
                uploaded_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (question_id, organisation_id)
                    REFERENCES questions(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS answer_drawings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                answer_id INTEGER NOT NULL,
                organisation_id INTEGER NOT NULL,
                storage_key TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                page_number INTEGER NOT NULL DEFAULT 1,
                uploaded_by INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (answer_id, organisation_id)
                    REFERENCES answers(id, organisation_id)
                    ON DELETE CASCADE
            )
        """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_question_reference_images_question_org
        ON question_reference_images(question_id, organisation_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_answer_drawings_answer_org
        ON answer_drawings(answer_id, organisation_id)
    """)

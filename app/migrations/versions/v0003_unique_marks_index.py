def upgrade(db):
    db.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_marks_submission_question
        ON marks (submission_id, question_id)
        """
    )

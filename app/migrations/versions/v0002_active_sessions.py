def upgrade(db):
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS active_sessions (
            user_id INTEGER PRIMARY KEY,
            session_token TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

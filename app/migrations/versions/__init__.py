from .v0001_user_visibility import upgrade as add_user_visibility
from .v0002_active_sessions import upgrade as create_active_sessions
from .v0003_unique_marks_index import upgrade as create_unique_marks_index


MIGRATIONS = [
    (
        "0001",
        "Add user visibility field",
        add_user_visibility,
    ),
    (
        "0002",
        "Create active sessions table",
        create_active_sessions,
    ),
    (
        "0003",
        "Create unique marks submission question index",
        create_unique_marks_index,
    ),
]

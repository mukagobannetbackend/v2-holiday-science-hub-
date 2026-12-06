def upgrade(db):
    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_platform_audit_logs_actor
        ON platform_audit_logs(actor_admin_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_platform_audit_logs_created_at
        ON platform_audit_logs(created_at)
    """)

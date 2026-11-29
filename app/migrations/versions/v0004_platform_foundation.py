def upgrade(db):
    primary_key = (
        "SERIAL PRIMARY KEY"
        if db.is_postgres
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )

    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS platform_admins (
            id {primary_key},
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            last_login_at TEXT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS organisations (
            id {primary_key},
            name TEXT NOT NULL,
            code TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending', 'active', 'suspended', 'rejected')),
            contact_name TEXT NOT NULL,
            contact_email TEXT NOT NULL,
            contact_phone TEXT,
            created_at TEXT NOT NULL,
            approved_at TEXT,
            approved_by INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            suspended_at TEXT,
            settings_json TEXT NOT NULL DEFAULT '{{}}'
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS platform_sessions (
            id {primary_key},
            admin_id INTEGER NOT NULL REFERENCES platform_admins(id)
                ON DELETE CASCADE,
            session_token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS subscription_plans (
            id {primary_key},
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL DEFAULT '',
            amount NUMERIC(14,2) NOT NULL CHECK(amount >= 0),
            currency TEXT NOT NULL DEFAULT 'UGX',
            billing_interval TEXT NOT NULL
                CHECK(billing_interval IN ('monthly', 'annual')),
            max_students INTEGER,
            max_staff INTEGER,
            storage_limit_mb INTEGER,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS subscriptions (
            id {primary_key},
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE RESTRICT,
            plan_id INTEGER NOT NULL
                REFERENCES subscription_plans(id) ON DELETE RESTRICT,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending', 'active', 'grace', 'expired', 'cancelled')),
            starts_at TEXT,
            ends_at TEXT,
            grace_ends_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (organisation_id, id)
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS subscription_payments (
            id {primary_key},
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE RESTRICT,
            subscription_id INTEGER,
            amount NUMERIC(14,2) NOT NULL CHECK(amount > 0),
            currency TEXT NOT NULL DEFAULT 'UGX',
            payment_method TEXT NOT NULL DEFAULT 'manual',
            provider TEXT,
            reference TEXT,
            provider_transaction_id TEXT,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending', 'verified', 'rejected', 'failed')),
            submitted_at TEXT NOT NULL,
            verified_by INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            verified_at TEXT,
            FOREIGN KEY (organisation_id, subscription_id)
                REFERENCES subscriptions(organisation_id, id)
                ON DELETE RESTRICT
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS platform_audit_logs (
            id {primary_key},
            actor_admin_id INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            action TEXT NOT NULL,
            target_type TEXT,
            target_id TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS platform_messages (
            id {primary_key},
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE CASCADE,
            sender_admin_id INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            read_at TEXT
        )
        """,
    ]

    for statement in statements:
        db.execute(statement)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_platform_sessions_admin
        ON platform_sessions(admin_id)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_subscriptions_organisation
        ON subscriptions(organisation_id, status)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_subscription_payments_organisation
        ON subscription_payments(organisation_id, status)
    """)

    db.execute("""
        CREATE INDEX IF NOT EXISTS idx_platform_messages_organisation
        ON platform_messages(organisation_id, created_at)
    """)

    # Payment references must be unique across the entire platform,
    # regardless of organisation or payment provider.
    db.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_subscription_payment_reference
        ON subscription_payments(reference)
        WHERE reference IS NOT NULL
    """)

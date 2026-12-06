def upgrade(db):
    primary_key = (
        "SERIAL PRIMARY KEY"
        if db.is_postgres
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )

    # Platform-managed promotion campaigns.
    db.execute(f"""
        CREATE TABLE promotion_campaigns (
            id {primary_key},
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL
                CHECK(method IN ('automatic', 'code')),
            discount_type TEXT NOT NULL
                CHECK(discount_type IN ('percentage', 'fixed')),
            discount_value NUMERIC(14,2) NOT NULL
                CHECK(discount_value > 0),
            code TEXT,
            starts_at TEXT NOT NULL,
            ends_at TEXT NOT NULL,
            max_uses INTEGER CHECK(max_uses IS NULL OR max_uses > 0),
            is_active INTEGER NOT NULL DEFAULT 1
                CHECK(is_active IN (0, 1)),
            created_by INTEGER REFERENCES platform_admins(id)
                ON DELETE SET NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            CHECK(starts_at < ends_at),
            CHECK(
                (method = 'automatic' AND code IS NULL)
                OR
                (method = 'code' AND code IS NOT NULL
                    AND length(trim(code)) > 0)
            ),
            CHECK(
                discount_type != 'percentage'
                OR discount_value <= 100
            )
        )
    """)

    # Codes are unique regardless of letter case.
    db.execute("""
        CREATE UNIQUE INDEX uq_promotion_campaign_code
        ON promotion_campaigns(upper(code))
        WHERE code IS NOT NULL
    """)

    db.execute("""
        CREATE INDEX idx_promotion_campaign_active_dates
        ON promotion_campaigns(is_active, starts_at, ends_at)
    """)

    # A campaign explicitly targets the plans it applies to.
    db.execute("""
        CREATE TABLE promotion_plan_targets (
            campaign_id INTEGER NOT NULL
                REFERENCES promotion_campaigns(id) ON DELETE CASCADE,
            plan_id INTEGER NOT NULL
                REFERENCES subscription_plans(id) ON DELETE RESTRICT,
            PRIMARY KEY (campaign_id, plan_id)
        )
    """)

    db.execute("""
        CREATE INDEX idx_promotion_targets_plan
        ON promotion_plan_targets(plan_id)
    """)

    # Preserve the exact commercial terms agreed when a subscription
    # is created. Legacy subscriptions are backfilled below.
    snapshot_columns = (
        ("plan_name_snapshot", "TEXT"),
        ("amount_snapshot", "NUMERIC(14,2)"),
        ("currency_snapshot", "TEXT"),
        ("billing_interval_snapshot", "TEXT"),
        ("discount_type_snapshot", "TEXT"),
        ("discount_value_snapshot", "NUMERIC(14,2)"),
        (
            "discount_amount_snapshot",
            "NUMERIC(14,2) NOT NULL DEFAULT 0",
        ),
        ("final_amount_snapshot", "NUMERIC(14,2)"),
        ("promotion_name_snapshot", "TEXT"),
        ("promotion_code_snapshot", "TEXT"),
    )

    for column, definition in snapshot_columns:
        db.execute(
            f"ALTER TABLE subscriptions ADD COLUMN {column} {definition}"
        )

    db.execute("""
        ALTER TABLE subscriptions
        ADD COLUMN promotion_campaign_id INTEGER
            REFERENCES promotion_campaigns(id) ON DELETE SET NULL
    """)

    # Preserve the original plan details for all existing subscriptions.
    db.execute("""
        UPDATE subscriptions
        SET
            plan_name_snapshot = (
                SELECT name FROM subscription_plans
                WHERE subscription_plans.id = subscriptions.plan_id
            ),
            amount_snapshot = (
                SELECT amount FROM subscription_plans
                WHERE subscription_plans.id = subscriptions.plan_id
            ),
            currency_snapshot = (
                SELECT currency FROM subscription_plans
                WHERE subscription_plans.id = subscriptions.plan_id
            ),
            billing_interval_snapshot = (
                SELECT billing_interval FROM subscription_plans
                WHERE subscription_plans.id = subscriptions.plan_id
            )
        WHERE plan_name_snapshot IS NULL
           OR amount_snapshot IS NULL
           OR currency_snapshot IS NULL
           OR billing_interval_snapshot IS NULL
    """)

    db.execute("""
        UPDATE subscriptions
        SET final_amount_snapshot = amount_snapshot
        WHERE final_amount_snapshot IS NULL
    """)

    # Every redemption belongs to a campaign and to a subscription
    # belonging to the same organisation.
    db.execute(f"""
        CREATE TABLE promotion_redemptions (
            id {primary_key},
            campaign_id INTEGER NOT NULL
                REFERENCES promotion_campaigns(id) ON DELETE RESTRICT,
            organisation_id INTEGER NOT NULL
                REFERENCES organisations(id) ON DELETE RESTRICT,
            subscription_id INTEGER NOT NULL,
            discount_amount NUMERIC(14,2) NOT NULL
                CHECK(discount_amount >= 0),
            final_amount NUMERIC(14,2) NOT NULL
                CHECK(final_amount >= 0),
            promotion_name_snapshot TEXT NOT NULL,
            promotion_code_snapshot TEXT,
            redeemed_at TEXT NOT NULL,
            FOREIGN KEY (organisation_id, subscription_id)
                REFERENCES subscriptions(organisation_id, id)
                ON DELETE RESTRICT,
            UNIQUE (campaign_id, subscription_id)
        )
    """)

    db.execute("""
        CREATE INDEX idx_promotion_redemptions_campaign
        ON promotion_redemptions(campaign_id, redeemed_at)
    """)

    db.execute("""
        CREATE INDEX idx_promotion_redemptions_organisation
        ON promotion_redemptions(organisation_id, redeemed_at)
    """)

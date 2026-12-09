
from .v0001_user_visibility import upgrade as add_user_visibility
from .v0002_active_sessions import upgrade as create_active_sessions
from .v0003_unique_marks_index import upgrade as create_unique_marks_index
from .v0004_platform_foundation import upgrade as create_platform_foundation
from .v0005_organisation_ownership import upgrade as add_organisation_ownership
from .v0006_remaining_organisation_ownership import (
    upgrade as add_remaining_organisation_ownership,
)
from .v0007_tenant_scoped_uniqueness import upgrade as add_tenant_scoped_uniqueness
from .v0008_question_drawings import upgrade as add_question_drawings
from .v0009_assessment_images import upgrade as add_assessment_images
from .v0010_scheduled_result_releases import upgrade as add_scheduled_releases
from .v0011_required_organisation_ownership import upgrade as require_organisation_ownership
from .v0012_required_audit_ownership import upgrade as require_audit_ownership
from .v0013_platform_audit_indexes import upgrade as add_platform_audit_indexes
from .v0014_platform_mfa import upgrade as add_platform_mfa
from .v0015_organisation_owners import upgrade as add_organisation_owners
from .v0016_quarterly_billing import upgrade as add_quarterly_billing
from .v0017_subscription_snapshots_promotions import upgrade as add_subscription_snapshots_promotions


from .v0018_platform_auth_throttling import upgrade as add_platform_auth_throttling
from .v0019_organisation_owner_invitations import upgrade as add_owner_invitations
from .v0020_owner_invitation_id_sequence import upgrade as add_owner_invitation_id_sequence
from .v0021_owner_invitation_throttles import upgrade as add_owner_invitation_throttles

from .v0022_subscription_entitlements_and_terms import upgrade as add_subscription_entitlements_and_terms
from .v0023_subscription_student_entitlement_snapshot import upgrade as add_subscription_student_entitlement_snapshot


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
    (
        "0004",
        "Create platform foundation tables",
        create_platform_foundation,
    ),
    (
        "0005",
        "Add first organisation ownership",
        add_organisation_ownership,
    ),
    (
        "0006",
        "Add remaining organisation ownership",
        add_remaining_organisation_ownership,
    ),
    (
        "0007",
        "Add tenant-scoped uniqueness to users, classes and subjects",
        add_tenant_scoped_uniqueness,
    ),
    (
        "0008",
        "Add question-specific drawing attachments",
        add_question_drawings,
    ),
    (
        "0009",
        "Add tenant-safe assessment images and drawing permissions",
        add_assessment_images,
    ),
    ("0010", "Add scheduled result releases", add_scheduled_releases),
    ("0011", "Require organisation ownership", require_organisation_ownership),
    ("0012", "Require tenant audit-log ownership", require_audit_ownership),
    ("0013", "Add platform audit-log indexes", add_platform_audit_indexes),
    ("0014", "Add Platform Super Admin MFA", add_platform_mfa),
    ("0015", "Add organisation owner relationships", add_organisation_owners),
    ("0016", "Add quarterly subscription billing", add_quarterly_billing),
    ("0017", "Add subscription snapshots and promotions", add_subscription_snapshots_promotions),
    ("0018", "Add Platform Super Admin authentication throttling", add_platform_auth_throttling),
    ("0019", "Add organisation owner password setup invitations", add_owner_invitations),
    ("0020", "Add PostgreSQL owner invitation ID generation", add_owner_invitation_id_sequence),
    ("0021", "Add organisation owner invitation throttling", add_owner_invitation_throttles),
    ("0022", "Add subscription settings and versioned terms acceptance", add_subscription_entitlements_and_terms),
    ("0023", "Snapshot agreed subscription student entitlements", add_subscription_student_entitlement_snapshot),
]

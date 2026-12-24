"""Role manifest for canonical 018; update with independently reviewed migrations."""
OWNER = "snapshot_owner"
RUNTIME = ("snapshot_reader","queue_runtime","queue_reviewer","session_resolver",
           "session_issuer","session_revoker","connector_reader","connector_audit","oidc_challenge_runtime","browser_session_runtime")
CANONICAL = tuple(sorted(set(RUNTIME + (
    "budget_fixture","snapshot_revoke","snapshot_seed","connector_seed","connector_revoker",
    "connector_audit_review","budget_runtime","budget_receipt_issuer","budget_reconciler",
    "budget_audit_review","oidc_challenge_runtime","artifact_writer","artifact_evidence_writer",
    "artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator",
    "recovery_auditor","role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker",
    "role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker",
    "production_grant_issuer","production_provider_approver","production_provider_revoker",
    "production_usage_reviewer","ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader",
    "vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver",
    "owner_password_runtime",
    "tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor",
))))
